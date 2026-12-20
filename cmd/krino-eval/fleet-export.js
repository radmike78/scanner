'use strict';

// The ledger uses inclusive UTC dates. Never evaluate a deadline against the
// browser clock, extend it for an exception or infer a closure date.
function fleetDay(text) {
  if(typeof text!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(text))return null;
  const ms=Date.parse(text+'T00:00:00Z');
  return Number.isFinite(ms)&&new Date(ms).toISOString().slice(0,10)===text ? ms/86400000 : null;
}

function fleetInstant(text) {
  if(typeof text!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(text)||
     fleetDay(text.slice(0,10))===null)return null;
  const ms=Date.parse(text);
  return Number.isFinite(ms)?ms:null;
}

function fleetTiming(row,snapshot) {
  const captured=fleetInstant(row.captured);
  const capture_month=captured===null||snapshot===null?'unknown':
    captured>snapshot?'future':new Date(captured).toISOString().slice(0,7);
  function days(date){
    const end=fleetDay(date);
    return end===null||snapshot===null?null:end-Math.floor(snapshot/86400000);
  }
  const left=days(row.due);
  let sla='unknown';
  if(row.state==='close')sla='closed';
  else if(row.overdue===true)sla='overdue';
  else if(!row.due)sla='undated';
  else if(left!==null&&left>=0)sla=left===0?'today':left<=7?'next_week':'later';
  let exception='none';
  if(row.state==='exception')exception='requested';
  if(row.state==='grant')exception='granted';
  if(row.state==='expired')exception='expired';
  if(row.state==='decline')exception='declined';
  const until=days(row.until);
  const expiring=exception==='granted'&&until!==null&&until>=0&&until<=7;
  return {capture_month,sla,days_to_due:sla==='closed'||sla==='unknown'?null:left,exception,expiring};
}

const fleetViews=[
  ['all','All matches',()=>true],
  ['late','Overdue',t=>t.sla==='overdue'],
  ['soon','Due today or within 7 days',t=>['today','next_week'].includes(t.sla)],
  ['missing','Missing or unclear deadline',t=>['undated','unknown'].includes(t.sla)],
  ['pending','Exception requested',t=>t.exception==='requested'],
  ['granted','Exception granted',t=>t.exception==='granted'],
  ['expiring','Grant ending within seven days',t=>t.expiring],
  ['expired','Exception expired',t=>t.exception==='expired'],
  ['declined','Exception declined',t=>t.exception==='declined'],
  ['repeat','Reported after closure',t=>t.recurrence]
];

// Keep each historical task separate. A capture month groups observations,
// never transitions. The campaign response contains current states only.
function fleetReport({rows,as_of,saved,other,total,focus='all',month=''}) {
  const owners=new Map(), months=new Map(), tasks=[];
  const totals=()=>({tasks:0,active:0,overdue:0,urgent:0,on_hold:0,undated:0});
  const summary=totals(), snapshot=fleetInstant(as_of);
  const sla={overdue:0,today:0,next_week:0,later:0,undated:0,unknown:0,closed:0};
  const exceptions={requested:0,granted:0,expired:0,declined:0,expiring:0,granted_overdue:0};
  const [,label,include]=fleetViews.find(([key])=>key===focus);
  for(const row of rows){
    const owner=row.owner||null;
    const timing=fleetTiming(row,snapshot);
    const period=timing.capture_month;
    if((month&&month!==period)||!include({...timing,recurrence:row.recurrence}))continue;
    if(!owners.has(owner))owners.set(owner,{owner,...totals()});
    if(!months.has(period))months.set(period,{capture_month:period,...totals(),reported_again:0,granted:0});
    const group=months.get(period);
    for(const item of [summary,owners.get(owner),group]){
      item.tasks++;
      if(row.state==='close')continue;
      item.active++;
      if(row.overdue)item.overdue++;
      if(row.priority==='Urgent')item.urgent++;
      if(row.held)item.on_hold++;
      if(!row.due)item.undated++;
    }
    sla[timing.sla]++;
    if(timing.exception!=='none')exceptions[timing.exception]++;
    if(timing.expiring)exceptions.expiring++;
    if(timing.exception==='granted'){
      group.granted++;
      if(row.overdue)exceptions.granted_overdue++;
    }
    if(row.recurrence)group.reported_again++;
    // Omit assignment handles, ledger contents and all other internal fields.
    tasks.push({
      job:row.job,index:row.index,captured:row.captured,origin:row.origin,
      application:row.application,asset:row.asset,advisory:row.advisory,
      component:row.component,installed:row.installed,
      ecosystem:row.package_scope?.ecosystem,distribution:row.package_scope?.distribution,
      platform:row.package_scope?.platform,stream:row.package_scope?.stream,
      priority:row.priority,state:row.state,owner,due:row.due,overdue:row.overdue,
      exception_end:row.until,recurrence:row.recurrence,action:row.action,
      change_risk:row.change,wave:row.wave,held:row.held,...timing,
      prior_job:row.prior_closure?.job,prior_index:row.prior_closure?.index
    });
  }
  return {
    schema:'krino.campaign-report/v1',as_of,
    scope:{saved_assessments:saved,jobs_without_results:other,all_tasks:total,matching_tasks:tasks.length,
      before_focus:rows.length,focus:label,capture_month_filter:month||'all'},
    coverage:'Tasks can repeat across assessments. Counts use current decisions grouped by capture month. Exceptions keep original deadlines. Closure does not prove a fix. Check each assessment for scanner coverage.',
    summary,sla,exceptions,months:[...months.values()].sort((a,b)=>b.capture_month.localeCompare(a.capture_month)),
    owners:[...owners.values()].sort((a,b)=>b.overdue-a.overdue||b.active-a.active||(a.owner||'').localeCompare(b.owner||'')),
    tasks
  };
}

function fleetCSV(report) {
  // Quoted fields still need protection against spreadsheet formulas.
  function cell(value) {
    let text=String(value??'');
    if(typeof value==='string'&&(/^[\s\p{Cc}\p{Cf}]*[=+@＝＋－＠-]/u.test(text)||/^[\t\r\n]/.test(text)))text="'"+text;
    return '"'+text.replaceAll('"','""')+'"';
  }
  if(!report.tasks.length)return '';
  const columns=Object.keys(report.tasks[0]);
  const metadata={as_of:report.as_of,...report.scope,coverage:report.coverage};
  const line=values=>values.map(cell).join(',')+'\r\n';
  return line([...Object.keys(metadata),...columns])+
    report.tasks.map(t=>line([...Object.values(metadata),...columns.map(c=>t[c])])).join('');
}

function fleetTaskPath(job,index) {
  if(typeof job!=='string'||!/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(job)||
    !Number.isSafeInteger(index)||index<0)return null;
  return '/local/report/'+job+'/view#task-'+index;
}

function fleetExport({el,rows,as_of,saved,other,total}) {
  const panel=el('details','','fleetExport');
  panel.append(el('summary','Campaign report'));
  // Rendering on demand keeps search responsive even for large histories.
  panel.ontoggle=()=>{
    if(!panel.open||panel.children.length>1)return;
    const data={rows,as_of,saved,other,total};
    let report=fleetReport(data);
    const filters=el('div','','fleetFilters'), output=el('div');
    const status=el('p');
    status.setAttribute('role','status');
    function choose(title,options){
      const label=el('label',title), select=el('select');
      for(const [key,text] of options){
        const option=el('option',text);
        option.value=key;
        select.append(option);
      }
      label.append(select);
      filters.append(label);
      return select;
    }
    const focus=choose('Report focus',fleetViews);
    const month=choose('Assessment month · UTC',[['','All months'],...report.months.map(m=>[m.capture_month,m.capture_month])]);
    panel.append(filters,status,output);
    month.onchange=focus.onchange=()=>{
      report=fleetReport({...data,month:month.value,focus:focus.value});
      draw();
    };
    function save(content,format){
      const a=el('a');
      a.download='krino-campaigns.'+format;
      const type=(format==='csv'?'text/csv':'application/json')+';charset=utf-8';
      const url=URL.createObjectURL(new Blob([content],{type}));
      a.href=url;
      try{a.click();}finally{setTimeout(()=>URL.revokeObjectURL(url),10000);}
    }
    function button(label,run){
      const b=el('button',label,'quiet');
      b.type='button';
      b.onclick=run;
      return b;
    }
    function taskList(){
      const review=el('details');
      const list=el('ol','','fleetSources');
      review.append(el('summary','Source tasks · '+report.tasks.length),list);
      let offset=0;
      const more=button('Show more sources',next);
      review.append(more);
      function next(){
        const start=offset;
        for(const t of report.tasks.slice(start,start+10)){
          const entry=el('li');
          const heading=[t.application,t.advisory,t.component,t.installed].filter(Boolean).join(' · ');
          const link=fleetTaskPath(t.job,t.index);
          const title=el(link?'a':'strong',heading||'Source task');
          if(link)title.href=link;
          entry.append(title,el('span',[t.owner||'Unassigned',t.state,t.due&&'Due '+t.due,
            t.exception_end&&'Exception end '+t.exception_end,t.captured,t.origin].filter(Boolean).join(' · ')));
          const prior=fleetTaskPath(t.prior_job,t.prior_index);
          if(prior){
            const a=el('a','Earlier closure');
            a.href=prior;
            entry.append(a);
          }
          list.append(entry);
          offset++;
        }
        more.hidden=offset===report.tasks.length;
        if(start){
          const first=list.children[start];
          first.tabIndex=-1;
          first.focus();
        }
      }
      next();
      return review;
    }
    function draw(){
      output.replaceChildren();
      const {summary:s,sla:d,exceptions:x,scope}=report;
      status.textContent=s.tasks+(s.tasks===1?' task':' tasks')+' in report · '+rows.length+' match the campaign filters · '+total+' total';
      const overview=el('div','','fleetSummary');
      const groups=[];
      if(s.tasks){
        overview.append(el('strong',s.active+' active · '+s.overdue+' overdue · '+s.urgent+' urgent · '+s.on_hold+' held'),
          el('h3','Deadlines · UTC'),
          el('p',d.today+' due today · '+d.next_week+' due in the next 7 days · '+d.later+' later · '+d.undated+' undated'+
          (d.unknown?' · '+d.unknown+' unclear':'')+' · '+d.closed+' closed by review'),
          el('h3','Exceptions'),
          el('p',x.requested+' pending · '+x.granted+' granted · '+x.expired+' expired · '+x.declined+' declined'),
          el('p',x.expiring+' grants end today or within 7 days · '+x.granted_overdue+' granted tasks are overdue'));
        function group(title,items,name,detail){
          const list=el('ul','','fleetOwners');
          list.tabIndex=0;
          list.setAttribute('aria-label',title);
          for(const item of items){
            const entry=el('li');
            entry.append(el('strong',name(item)),el('span',detail(item)));
            list.append(entry);
          }
          const section=el('details');
          section.append(el('summary',title),list);
          groups.push(section);
        }
        group('Owners',report.owners,i=>i.owner?'Owner · '+i.owner:'Unassigned',
          i=>i.tasks+' tasks · '+i.active+' active · '+i.overdue+' overdue · '+i.urgent+' urgent');
        group('History by assessment month',report.months,i=>i.capture_month,
          i=>i.tasks+' tasks · '+i.active+' active · '+i.overdue+' overdue · '+i.granted+' grants · '+i.reported_again+' reported after closure');
      }else{
        overview.append(el('p','No matching tasks. Check your filters and assessment coverage.'));
      }
      overview.append(el('p',report.coverage),
        el('p',saved+' saved assessments · '+other+' jobs without results in history · Snapshot '+as_of));
      const actions=el('div','','actions');
      if(s.tasks)actions.append(button('Save tasks CSV',()=>save(fleetCSV(report),'csv')));
      actions.append(button('Save report JSON',()=>save(JSON.stringify(report),'json')),
        button('Print summary',()=>{
          const sheet=el('article','','fleetPrint');
          sheet.append(el('h1','Krino · Campaign report'),
            el('p',scope.focus+' · Assessment month '+scope.capture_month_filter),status.cloneNode(true),overview.cloneNode(true));
          for(const section of groups){
            sheet.append(el('h2',section.firstChild.textContent),section.lastChild.cloneNode(true));
          }
          document.body.append(sheet);
          document.body.classList.add('fleetPrinting');
          try{window.print();}finally{
            document.body.classList.remove('fleetPrinting');
            sheet.remove();
          }
        }));
      output.append(overview,actions,...groups);
      if(s.tasks)output.append(taskList());
    }
    draw();
  };
  return panel;
}
