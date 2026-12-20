'use strict';
// Preserve per-capture semantics. A job count cannot tell how many distinct
// vulnerabilities exist across images or whether a remediation worked.
function historyReport(jobs,query,filter,order,asOf){
  const text=query.trim().toLowerCase();
  function status(j){
    if(j.state==='partial'&&j.captured)return 'incomplete';
    if(j.state!=='complete'||!j.captured)return ['running','queued'].includes(j.state)?'pending':'unusable';
    if(!Number.isSafeInteger(j.gaps)||j.gaps!==0)return 'incomplete';
    if(j.origin.startsWith('Native')||!Number.isSafeInteger(j.instances))return 'inventory';
    return 'reported';
  }
  const rows=jobs.filter(j=>(filter==='all'||status(j)===filter)&&
    [j.label,j.id,j.origin,j.revision,j.profile_id,...(j.kinds||[])].some(v=>v&&v.toLowerCase().includes(text)));
  const timestamp=j=>Date.parse(j.created);
  rows.sort((a,b)=>(order==='label'?(a.label||'').localeCompare(b.label||''):
    (order==='oldest'?1:-1)*(timestamp(a)-timestamp(b)))||a.id.localeCompare(b.id));
  const counts={reported:0,incomplete:0,inventory:0,pending:0,unusable:0};
  const records=rows.map(j=>{
    const coverage=status(j);
    counts[coverage]++;
    const captured=['complete','partial'].includes(j.state)&&j.captured;
    return {job:j.id,label:j.label,origin:j.origin,revision:j.revision,state:j.state,coverage,
      submitted:j.created,captured:captured||null,profile:j.profile_id||null,kinds:j.kinds||[],
      reported_instances:captured&&coverage!=='inventory'&&Number.isSafeInteger(j.instances)&&
        (j.instances>0||coverage==='reported')?j.instances:null,
      incomplete_runs:captured?j.gaps??null:null,
      report:captured?'/local/report/'+j.id+'/view':null};
  });
  return {schema:'krino.history/v1',as_of:asOf,source:'Local assessment history',total:jobs.length,
    filter,search_applied:!!text,order,counts,records};
}

function historyControls({el,$,render}){
  const query=$('historySearch'),filter=$('historyFilter'),order=$('historyOrder');
  const list=$('list'),actions=$('historyActions');
  let jobs=[],analyst=false,asOf,report;
  function draw(){
    report=historyReport(jobs,query.value,filter.value,order.value,asOf);
    const {records,counts}=report;
    const byID=new Map(jobs.map(j=>[j.id,j]));
    $('historyTools').hidden=!jobs.length;
    $('historyTools').querySelector('summary').textContent=report.search_applied||report.filter!=='all'?
      'Filter and export reports · Showing '+records.length+' of '+jobs.length:'Filter and export reports';
    $('historyTally').textContent=records.length+' of '+jobs.length+' jobs · '+counts.incomplete+
      ' incomplete · '+counts.unusable+' without a report · '+counts.pending+' pending';
    actions.hidden=!records.length;
    list.replaceChildren(...records.map(j=>render(byID.get(j.job),jobs,analyst)));
    if(!jobs.length)list.append(el('p','No local assessments yet. The synthetic demo is kept separate.'));
    else if(!records.length)list.append(el('p','No matching assessments. Clear filters to see all jobs.'));
  }
  query.oninput=filter.onchange=order.onchange=draw;
  $('historyClear').onclick=()=>{query.value='';filter.value='all';order.value='newest';draw();query.focus();};
  function save(kind){
    if(!report?.records.length)return;
    const content=kind==='json'?JSON.stringify(report,null,2):fleetCSV({as_of:asOf,
      scope:{source:report.source,total:report.total,selection:report.filter,search_applied:report.search_applied},
      coverage:'Per job only',tasks:report.records.map(({coverage,...rest})=>({status:coverage,...rest}))});
    const url=URL.createObjectURL(new Blob([content],{type:kind==='json'?'application/json':'text/csv;charset=utf-8'}));
    const a=el('a');a.href=url;a.download='assessment-history.'+kind;a.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  $('historyCSV').onclick=()=>save('csv');
  $('historyJSON').onclick=()=>save('json');
  $('historyPrint').onclick=()=>{
    if(!report?.records.length)return;
    const page=el('article','','fleetPrint'),items=el('ol');
    page.append(el('h1','Local assessment history'),el('p',asOf),el('p',$('historyTally').textContent),
      el('p','Per job. Some reports can cover the same asset. Missing results are unknown.'),items);
    for(const row of report.records){
      const item=el('li');
      item.append(el('strong',row.label||row.job),el('p',row.origin+' · '+row.state+' · '+row.coverage),
        el('p',row.submitted+' · Reported findings '+(row.reported_instances??'unknown')+' · Incomplete runs '+(row.incomplete_runs??'unknown')),
        el('p',row.report||row.job));
      items.append(item);
    }
    document.body.append(page);document.body.classList.add('fleetPrinting');
    try{window.print();}finally{document.body.classList.remove('fleetPrinting');page.remove();}
  };
  return (rows,allowed)=>{jobs=rows;analyst=allowed;asOf=new Date().toISOString();draw();};
}
