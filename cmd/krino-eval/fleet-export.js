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

// A task may close several times. Count the latest review only while closed,
// but retain prior transitions for inspection. Never infer a date of closure
// from a scan or treat expired approvals as extensions.
function fleetHistory(row,snapshot){
  const h=row.deadline_history, closed=row.state==='close';
  const missing={
    original_due:null,deadline_changes:null,extensions:null,late_extensions:null,reopens:null,
    closure_month:closed?'unknown':null,
    closed_at:null,original_outcome:closed?'unknown':null,latest_outcome:closed?'unknown':null,
    omitted_events:null,deadline_events:null
  };
  if(!h||snapshot===null||!Array.isArray(h.points)||h.points.length<1||h.points.length>8||
     h.points[0]?.change!=='assigned'||![h.changes,h.extensions,h.late_extensions,h.reopens,h.omitted].every(
       n=>Number.isSafeInteger(n)&&n>=0&&n<=4096)||h.extensions>h.changes||h.late_extensions>h.extensions||
     h.points.length+h.omitted!==1+h.changes+h.reopens*2+(closed?1:0))return missing;
  const points=[];
  let last=-Infinity;
  for(const p of h.points){
    const at=fleetInstant(p?.at);
    if(at===null||at<last||at>snapshot||fleetDay(p.due)===null||
       !['assigned','extended','shortened','closed','reopened'].includes(p.change))return missing;
    last=at;
    const point={at:p.at,change:p.change,due:p.due};
    if(p.change==='extended')point.late_extension=p.late_extension===true;
    if(p.change==='closed'){
      if(![p.outcome,p.original_outcome].every(value=>value==='on_time'||value==='late'))return missing;
      point.outcome=p.outcome;
      point.original_outcome=p.original_outcome;
    }
    points.push(point);
  }
  const end=points[points.length-1];
  if(end.due!==row.due||(end.change==='closed')!==closed)return missing;
  return {
    original_due:points[0].due,deadline_changes:h.changes,extensions:h.extensions,late_extensions:h.late_extensions,reopens:h.reopens,
    closure_month:closed?new Date(last).toISOString().slice(0,7):null,
    closed_at:closed?end.at:null,original_outcome:end.original_outcome||null,latest_outcome:end.outcome||null,
    omitted_events:h.omitted,deadline_events:points
  };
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
  return {capture_month,sla,days_to_due:sla==='closed'||sla==='unknown'?null:left,exception,expiring,...fleetHistory(row,snapshot)};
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
  ['recheck','Reassess exception',t=>t.review],
  ['repeat','Reported after closure',t=>t.recurrence],
  ['changed','Deadline changed',t=>t.deadline_changes>0],
  ['extended','Deadline extended',t=>t.extensions>0],
  ['extended_late','Extended after due date',t=>t.late_extensions>0],
  ['reopened','Reopened after review closure',t=>t.reopens>0],
  ['original_late','Closed after original deadline',t=>t.original_outcome==='late'],
  ['latest_late','Closed after final deadline',t=>t.latest_outcome==='late'],
  ['met','Closed by final deadline',t=>t.latest_outcome==='on_time']
];

// Keep each historical task separate. A capture month groups observations,
// never transitions. A changed deadline does not move the assessment month.
function fleetReport({rows,as_of,saved,other,total,focus='all',month=''}) {
  const owners=new Map(), months=new Map(), tasks=[];
  const totals=()=>({tasks:0,active:0,overdue:0,urgent:0,on_hold:0,undated:0});
  const summary=totals(), snapshot=fleetInstant(as_of);
  const sla={overdue:0,today:0,next_week:0,later:0,undated:0,unknown:0,closed:0};
  const exceptions={requested:0,granted:0,expired:0,declined:0,expiring:0,granted_overdue:0};
  const outcome=()=>({on_time:0,late:0,unknown:0});
  const deadlines={changed:0,extended:0,extended_late:0,reopened:0,original:outcome(),latest:outcome()};
  const closureMonths=new Map();
  const [,label,include]=fleetViews.find(([key])=>key===focus);
  for(const row of rows){
    const owner=row.owner||null;
    const timing=fleetTiming(row,snapshot);
    const period=timing.capture_month;
    if((month&&month!==period)||!include({...timing,recurrence:row.recurrence,review:row.exception_review}))continue;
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
    if(timing.deadline_changes>0)deadlines.changed++;
    if(timing.extensions>0)deadlines.extended++;
    if(timing.late_extensions>0)deadlines.extended_late++;
    if(timing.reopens>0)deadlines.reopened++;
    if(row.state==='close'){
      const key=timing.closure_month;
      if(!closureMonths.has(key))closureMonths.set(key,{closure_month:key,original:outcome(),latest:outcome()});
      for(const counts of [deadlines,closureMonths.get(key)]){
        counts.original[timing.original_outcome]++;
        counts.latest[timing.latest_outcome]++;
      }
    }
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
      exception_review:row.exception_review,prior_exception_job:row.prior_exception?.job,prior_exception_index:row.prior_exception?.index,
      change_risk:row.change,wave:row.wave,held:row.held,...timing,
      prior_job:row.prior_closure?.job,prior_index:row.prior_closure?.index
    });
  }
  return {
    schema:'krino.campaign-report/v1',as_of,
    scope:{saved_assessments:saved,jobs_without_results:other,all_tasks:total,matching_tasks:tasks.length,
      before_focus:rows.length,focus:label,capture_month_filter:month||'all'},
    coverage:'Tasks can repeat across assessments. Exceptions do not extend deadlines. Only the latest closure of a currently closed task counts. A review decision cannot prove a fix. Check each assessment for scanner coverage.',
    summary,sla,exceptions,deadlines,months:[...months.values()].sort((a,b)=>b.capture_month.localeCompare(a.capture_month)),
    closure_months:[...closureMonths.values()].sort((a,b)=>b.closure_month.localeCompare(a.closure_month)),
    owners:[...owners.values()].sort((a,b)=>b.overdue-a.overdue||b.active-a.active||(a.owner||'').localeCompare(b.owner||'')),
    tasks
  };
}

// Counts only is a new projection. Never copy arbitrary fields, scope,
// annotations, identifiers, dates, owners or individual task records.
function fleetCounts({summary:s,sla:d,exceptions:x,deadlines:h}){
  const counts={
    tasks:s.tasks,active:s.active,overdue:s.overdue,urgent:s.urgent,on_hold:s.on_hold,
    due_today:d.today,due_next_week:d.next_week,due_later:d.later,undated:d.undated,
    unknown_deadline:d.unknown,closed_by_review:d.closed,extended:h.extended,
    extended_late:h.extended_late,reopened:h.reopened,
    late_original:h.original.late,late_final:h.latest.late,
    pending:x.requested,granted:x.granted,granted_overdue:x.granted_overdue,
    expired:x.expired,expiring:x.expiring,declined:x.declined
  };
  if(!Object.values(counts).every(n=>Number.isSafeInteger(n)&&n>=0))return null;
  return counts;
}

function fleetCSV(report) {
  // Quoted fields still need protection against spreadsheet formulas.
  function cell(value) {
    let text=Array.isArray(value)?JSON.stringify(value):String(value??'');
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
  // With no assessments yet the server sends no rows at all, not an empty list.
  rows=rows||[];
  const panel=el('details','','fleetExport');
  panel.append(el('summary','Campaign report'));
  function utc(value){
    const at=fleetInstant(value);
    return at===null?'Time unclear':new Date(at).toISOString().slice(0,19).replace('T',' ')+' UTC';
  }
  const taskCount=n=>n+(n===1?' task':' tasks');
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
    const detail=choose('Report detail',[['full','Tasks and owners'],['counts','Counts only']]);
    panel.append(filters,status,output);
    detail.onchange=month.onchange=focus.onchange=()=>{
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
    function timeline(t){
      const section=el('details');
      const label={assigned:'First deadline',shortened:'Deadline shortened',extended:'Deadline extended',
        closed:'Closed by review',reopened:'Reopened'};
      const outcome=value=>value==='on_time'?'on time':'late';
      section.append(el('summary','Deadline history'+(t.original_due!==t.due?' · '+t.original_due+' → '+t.due:'')));
      const list=el('ol');
      for(const [i,p] of t.deadline_events.entries()){
        if(i===1&&t.omitted_events)list.append(el('li',t.omitted_events+' intermediate events omitted. Open the source task for the full record.'));
        const line=el('li');
        line.append(el('strong',label[p.change]+' · due '+p.due),el('span',utc(p.at)));
        if(p.late_extension)line.append(el('span','Already overdue when extended'));
        if(p.change==='closed')line.append(el('span','Original deadline · '+outcome(p.original_outcome)+' · Deadline at closure · '+outcome(p.outcome)));
        list.append(line);
      }
      section.append(list);
      return section;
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
          entry.append(title,el('span',[t.owner||'Unassigned',t.state==='close'?'Closed by review':t.state,t.due&&'Due '+t.due,
            t.exception_end&&'Exception end '+t.exception_end,'Captured '+utc(t.captured),t.origin].filter(Boolean).join(' · ')));
          if(t.exception_review){
            entry.append(el('span',t.exception_review));
            const path=fleetTaskPath(t.prior_exception_job,t.prior_exception_index);
            if(path){
              const source=el('a','Earlier exception');
              source.href=path;
              entry.append(source);
            }
          }
          if(t.deadline_events)entry.append(timeline(t));
          else if(t.due||t.state==='close')entry.append(el('span','Deadline history unavailable. Refresh tasks or open the source record.'));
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
    function printSheet(sheet){
      document.body.append(sheet);
      document.body.classList.add('fleetPrinting');
      try{window.print();}finally{
        document.body.classList.remove('fleetPrinting');
        sheet.remove();
      }
    }
    function showCounts(){
      const counts=fleetCounts(report);
      if(!counts){
        status.textContent='Cannot verify these counts. Refresh the report.';
        return;
      }
      status.textContent=taskCount(counts.tasks)+' in report · Counts only';
      const summary=el('div','','fleetSummary'),actions=el('div','','actions');
      summary.append(el('strong',counts.active+' active · '+counts.overdue+' overdue · '+counts.urgent+' urgent'),
        el('p','Exports omit names, identifiers and dates. Small groups may still identify people. Turn off browser headers and footers before printing.'));
      const list=el('dl','','fleetCounts');
      for(const [label,n] of Object.entries(counts)){
        list.append(el('dt',label.replaceAll('_',' ')),el('dd',String(n)));
      }
      const preview=el('details');
      preview.append(el('summary','Review exported counts'),list);
      const note='Filtered campaign tasks may repeat across assessments. Review closure does not verify a fix.';
      summary.append(el('p',note));
      actions.append(
        button('Save counts CSV',()=>save(Object.keys(counts).join(',')+'\r\n'+Object.values(counts).join(',')+'\r\n','csv')),
        button('Save counts JSON',()=>save(JSON.stringify(counts),'json')),
        button('Print counts',()=>{
          const sheet=el('article','','fleetPrint');
          sheet.append(el('h1','Krino · Campaign counts'),el('p',note),list.cloneNode(true));
          printSheet(sheet);
        })
      );
      output.append(summary,actions,preview);
    }
    function draw(){
      output.replaceChildren();
      if(detail.value==='counts')return showCounts();
      const {summary:s,sla:d,exceptions:x,scope}=report;
      status.textContent=taskCount(s.tasks)+' in report · '+rows.length+' after campaign filters · '+total+' total';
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
        const reassess=report.tasks.filter(task=>task.exception_review).length;
        if(reassess)overview.append(el('p',taskCount(reassess)+' requiring exception review'));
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
          i=>taskCount(i.tasks)+' · '+i.active+' active · '+i.overdue+' overdue · '+i.urgent+' urgent');
        const h=report.deadlines;
        if(d.closed||h.changed||h.reopened){
          const results=x=>x.on_time+' on time · '+x.late+' late · '+x.unknown+' unknown';
          group('Deadline changes and closures',[
            ['Selected tasks',h.changed+' with date changes · '+h.extended+' with extensions · '+h.reopened+' reopened after closure'],
            ['Extended after due date',taskCount(h.extended_late)],
            ['Closed tasks · original date',results(h.original)],
            ['Closed tasks · final date',results(h.latest)]
          ],i=>i[0],i=>i[1]);
          if(d.closed)group('History by closure month · UTC',report.closure_months,
            i=>i.closure_month,i=>'Original · '+results(i.original)+' / Final · '+results(i.latest));
        }
        group('History by assessment month',report.months,i=>i.capture_month,
          i=>taskCount(i.tasks)+' · '+i.active+' active · '+i.overdue+' overdue · '+i.granted+' grants · '+i.reported_again+' reported after closure');
      }else{
        overview.append(el('p','No matching tasks. Check your filters and assessment coverage.'));
      }
      overview.append(el('p',report.coverage),
        el('p',saved+' saved assessments · '+other+' jobs without results in history · Snapshot '+utc(as_of)));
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
          printSheet(sheet);
        }));
      output.append(overview,actions,...groups);
      if(s.tasks)output.append(taskList());
    }
    draw();
  };
  return panel;
}
