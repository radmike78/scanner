'use strict';
(() => {
  const $ = (selector) => document.querySelector(selector);
  const {
    Portfolio: p,
    Tasks,
    Subjects,
    Session: s,
  } = JSON.parse($('#data').content.textContent);
  $('#data').remove();
  if (s.Evaluation || s.Local) {
    const labels = { scan: 'Scan workloads', verify: 'Remediate vulnerabilities',
      inventory: 'Explore assets', reports: 'Generate reports' };
    for (const task of Tasks) task.Label = labels[task.ID] || task.Label;
    Tasks.push({ ID: 'integrations', Label: 'Configure integrations', Keywords: 'connect platform identity' },
      { ID: 'tools', Label: 'View all tools', Keywords: 'browse' });
  }
  Tasks.push({ID:'practices',Label:'Best practices',Keywords:'hardening configuration vendor lifecycle guidance security operations recovery availability performance readiness'});
  const main = $('main'),
    dialog = $('dialog'),
    total = p.totals;
  const list = (p.instances || []).map((f, id) => ({
    ...f,
    id,
    engines: f.reporting_engines,
    Level: f.review_priority.level,
    Severity: f.review_priority.severity,
    Reasons: f.review_priority.reasons,
  }));
  const order = ['Urgent', 'High', 'Review', 'Routine', 'Reviewed'];
  list.sort(
    (a, b) =>
      order.indexOf(a.Level) - order.indexOf(b.Level) ||
      Number(b.conflicting_proposals) - Number(a.conflicting_proposals),
  );
  const runs = p.coverage,
    completed = runs.length - total.incomplete_runs,
    history = s.History || [];
  // A saved signature records the check at export. Keep the execution
  // outcome intact when its evidence later becomes historical.
  const imageRuns = runs.filter(r => r.image);
  function validity(r, now = Date.now()) {
    if (!r.image) return '';
    const issued = Date.parse(r.image.database_issued_at);
    const expires = Date.parse(r.image.database_expires_at);
    const until = Date.parse(p.snapshot_authentication?.valid_until);
    if (!(issued < expires) || !Number.isFinite(until)) return 'Validity unknown';
    if (now < issued) return 'Database not yet valid';
    if (now >= expires) return 'Database expired';
    if (now >= until) return 'Assessment expired';
    return '';
  }
  const needsReview = r => r.status !== 'complete' || Boolean(validity(r));
  function freshnessNotice() {
    if (!imageRuns.length) return;
    const old = main.querySelector('[data-source-alert]');
    const now = Date.now();
    const affected = imageRuns.filter(r => validity(r, now));
    if (!affected.length) { old?.remove(); return; }
    const message = 'Historical evidence · ' + quantity(affected.length, 'engine run') +
      ' outside current validity. Refresh the sources and reassess before using these results.';
    if (old?.dataset.sourceAlert === message) return;
    const warning = el('div','coverage-alert',icon('risks'),el('span','',message),
      link('Check validity',()=>go('inventory',{gaps:true})));
    warning.dataset.sourceAlert = message;
    warning.setAttribute('role','alert');
    if (old) old.replaceWith(warning);
    else main.prepend(warning);
  }
  if (imageRuns.length) {
    window.addEventListener('focus', freshnessNotice);
    document.addEventListener('visibilitychange', freshnessNotice);
    window.setInterval(freshnessNotice, 15000);
  }
  const apps = [...new Set(runs.map((r) => r.application))].sort();
  const stamp =
    new Date(p.captured_at).toLocaleString('en-GB', {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: 'UTC',
    }) + ' UTC';
  const high = list.filter((f) => ['Urgent', 'High'].includes(f.Level));
  const byEngine = new Map(runs.map((r) => [JSON.stringify([r.asset, r.engine]), r]));
  const paths = {
    moon:'M21 13a9 9 0 1 1-10-10A8 8 0 0 0 21 13Z',
    sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
    integrations: 'M9 14l6-6m-4-1 2-2a4 4 0 1 1 6 6l-2 2m-4 3-2 2a4 4 0 1 1-6-6l2-2',
    scan: 'M8 3H4a1 1 0 0 0-1 1v4m13-5h4a1 1 0 0 1 1 1v4M3 16v4a1 1 0 0 0 1 1h4m8 0h4a1 1 0 0 0 1-1v-4M7 9l5-3 5 3v6l-5 3-5-3zM7 9l5 3 5-3m-5 3v6',
    risks: 'M12 3l10 17H2L12 3zm0 6v5m0 3v.1',
    verify: 'M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5l8-3zM8 12l3 3 5-6',
    compliance: 'M8 5H5v16h14V5h-3M9 3h6v4H9zM8 12l1 1 2-2m2 1h3m-8 5l1 1 2-2m2 1h3',
    inventory: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
    reports: 'M12 3v12m-5-5l5 5 5-5M4 15v5h16v-5',
    search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5l6 6',
    arrow: 'M4 12h16m-6-6l6 6-6 6',
    chevron: 'M9 5l7 7-7 7',
    close: 'M6 6l12 12M6 18L18 6',
    lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
    home: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    clock: 'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M12 6v6l4 2',
    tools: 'M4 4h5v5H4zM15 4h5v5h-5zM4 15h5v5H4zM15 15h5v5h-5z',
    check: 'M5 12l5 5L20 6',
    back: 'M20 12H4m6-6l-6 6 6 6',
    print: 'M6 8V3h12v5M6 17H3V8h18v9h-3M6 14h12v7H6z',
  };
  function el(tag, cls, ...children) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.append(...children.filter((c) => c !== null && c !== undefined));
    return e;
  }
  function icon(name) {
    const ns = 'http://www.w3.org/2000/svg',
      svg = document.createElementNS(ns, 'svg'),
      path = document.createElementNS(ns, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    path.setAttribute('d', paths[name]);
    svg.append(path);
    return svg;
  }
  function btn(cls, fn, ...children) {
    const b = el('button', cls, ...children);
    b.type = 'button';
    b.onclick = fn;
    return b;
  }
  function link(label, fn) {
    return btn('link', fn, label, icon('arrow'));
  }
  function localLink(label = 'My assessments', fragment = '') {
    const a = el('a', 'link', label, icon('arrow'));
    a.href = '/local/' + fragment;
    return a;
  }
  function input(placeholder) {
    const e = el('input');
    e.type = 'search';
    e.placeholder = placeholder;
    e.setAttribute('aria-label', placeholder);
    return e;
  }
  function select(label, items, action) {
    const sel = el('select');
    sel.setAttribute('aria-label', label);
    sel.add(new Option(label, ''));
    for (const item of items) sel.add(new Option(item, item));
    sel.onchange = action;
    return sel;
  }
  const quantity = (number, noun) => number + ' ' + noun + (number === 1 ? '' : 's');
  const text = (...children) => el('p', 'muted', ...children);
  const h2 = (t) => el('h2', '', t);
  const row = (...children) => el('div', 'row', ...children);
  const badge = (v, c = '') => el('span', 'badge ' + c, v);
  const state = (v) => badge(v.replaceAll('_', ' '), v === 'complete' ? 'ok' : 'gap');
  const note = (title, copy) => el('div', 'note', el('strong', '', title), text(copy));
  const kv = (key, value) => el('div', 'kv', el('span', 'muted', key), el('span', '', value));
  function panel(title, ...children) {
    const close = btn('close', () => dialog.close(), icon('close'));
    close.setAttribute('aria-label', 'Close');
    const heading = h2(title);
    heading.id = 'title';
    dialog.replaceChildren(row(heading, close), ...children);
    dialog.showModal();
    dialog.scrollTop = 0;
  }
  function download(url, label) {
    const a = el('a', 'download', icon('reports'), label);
    a.href = url;
    a.download = '';
    return a;
  }
  // The export is built from counts and fixed vocabulary only. Never serialize
  // the selected objects and try to redact fields after the fact.
  function countReport() {
    const app = select('All applications', apps, refresh);
    const priority = select('All priorities', order, refresh);
    const summary = el('div', 'stack');
    summary.setAttribute('aria-live','polite');
    function aggregate() {
      const inScope = x => !app.value || x.application === app.value;
      const scans = runs.filter(inScope);
      const findings = list.filter(f=>inScope(f) && (!priority.value || f.Level===priority.value));
      const ids = new Set(findings.map(f=>f.id));
      const reviews = findings.map(caseInfo);
      const gap = !scans.length || scans.some(r=>r.status!=='complete' || validity(r)) ||
        !!p.snapshot_authentication?.policy_incomplete_runs;
      const counts = {
        'Source': s.Evaluation ? 'Synthetic sample' : s.Lab ? 'Lab' : 'Saved assessment',
        'Scope': app.value ? 'One application' : 'All applications',
        'Priority': order.find(level=>level===priority.value) || 'All',
        'Coverage': gap ? 'Incomplete or expired' : 'As reported',
        'Application runs': scans.length,
        'Incomplete runs': scans.filter(r=>r.status!=='complete').length,
        'Observed instances': findings.length,
        'Distinct advisories observed': new Set(findings.map(f=>f.advisory)).size,
        'Scanner disagreements': findings.filter(f=>f.overlap.disagreements?.length).length,
        'Conflicting fixes': findings.filter(f=>f.conflicting_proposals).length,
        'Campaigns involved': (p.campaigns||[]).filter(c=>c.finding_indices.some(id=>ids.has(id))).length,
      };
      if (s.Role && !s.Current) {
        counts['Decisions in view'] = reviews.reduce((n,r)=>n+r.events.length,0);
        counts['Overdue'] = reviews.filter(r=>r.overdue).length;
        counts['Active exceptions'] = reviews.filter(r=>r.status==='grant').length;
        counts['Expired exceptions or requests'] = reviews.filter(r=>r.status==='expired').length;
        counts['Approved for testing'] = reviews.filter(r=>r.status==='approve').length;
        counts['Closed by review'] = reviews.filter(r=>r.status==='close').length;
      }
      return counts;
    }
    function lines(counts) {
      return Object.entries(counts).map(([k,v])=>kv(k,String(v)));
    }
    function refresh() {
      summary.replaceChildren(...lines(aggregate()));
    }
    function save(format) {
      const counts=aggregate();
      const data=format==='json'?JSON.stringify(counts,null,2):
        'Metric,Value\r\n'+Object.entries(counts).map(([k,v])=>k+','+v+'\r\n').join('');
      const blob=new Blob([data],{type:format==='json'?'application/json':'text/csv;charset=utf-8'});
      const url=URL.createObjectURL(blob);
      const a=download(url,'Download');
      a.download='krino-counts.'+format;
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url),10000);
    }
    refresh();
    return el('details','',el('summary','','Filtered counts only'),
      text('Excludes names, IDs, dates and free text. Small counts may identify a team. The priority filter applies to findings and reviews, not scanner runs.'),
      el('div','stack', app,priority,summary,
        text('Counts describe reported evidence. Zero observations cannot establish safety. Review decisions do not establish remediation.'),
        el('div','row wrap',
          btn('quiet',()=>save('csv'),'Counts CSV'),
          btn('quiet',()=>save('json'),'Counts JSON'),
          btn('quiet',()=>{
            countsForPrint=lines(aggregate());
            dialog.close();
            window.print();
          },'Print counts'))));
  }
  let countsForPrint;
  function exports() {
    const buttons = el(
      'div',
      'stack',
      btn(
        'primary',
        () => {
          dialog.close();
          window.print();
        },
        icon('print'),
        'Print or save as PDF',
      ),
    );
    if (s.Role || s.Evaluation) {
      const base = s.Local ? s.ReportRoot : s.Current ? '/current/' + p.snapshot_sha256 : '';
      buttons.append(
        download(base + '/assessment.xlsx', 'Excel workbook'),
        download(base + '/assessment.csv', 'CSV evidence'),
        download(base + '/assessment.json', 'JSON portfolio'),
        download(base + '/assessment.sarif', 'SARIF findings'),
      );
      if (s.Evaluation) buttons.append(
        download('/assessment.html', 'HTML report'),
        download('/sample.json', 'Original sample evidence'),
        download('/poam.json', 'Draft OSCAL POA&M'),
      );
      else if (s.Local) buttons.append(
        download(base + '/assessment.html', 'HTML report'),
        download(base + '/snapshot.json', 'Normalized snapshot'),
        download(base + '/source.json', 'Stored assessment input'),
        download(base + '/history.json', 'Local review history'),
      );
      else if (!s.Current) buttons.append(download('/history.json', 'Review history (JSON)'));
    } else
      buttons.append(
        text('For an Excel workbook, export this saved assessment with the Krino CLI.'),
        el('code', '', 'krino report --snapshot FILE --format xlsx > assessment.xlsx'),
      );
    panel(
      'Export assessment',
      countReport(),
      text(
        (s.Evaluation ? 'Synthetic data. ' : '') + 'Includes all applications in this report, regardless of view filters. Keep exported files private.',
      ),
      buttons,
    );
  }
  const local = s.Local || s.Evaluation;
  function setTheme(theme) {
    document.documentElement.dataset.theme=theme;
    try { localStorage.setItem('krino-theme',theme); } catch { /* offline reports may have no storage */ }
  }
  let preferred = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  try { preferred=localStorage.getItem('krino-theme') || preferred; } catch {}
  setTheme(preferred==='dark'?'dark':'light');

  function searchTasks() {
    const q=input('Search tasks, e.g. “Show my risks”');
    const matches=el('div','stack');
    const info=el('div','sr');
    info.setAttribute('role','status');
    let options=[];
    function draw() {
      const words=(q.value.toLowerCase().match(/[\p{L}\p{N}]+/gu)||[]).filter(w=>
        !'i want to the a an my can you please how do for on me show is are with this our'.split(' ').includes(w));
      options=Tasks.filter(t=>words.every(w=>(t.Label+' '+t.Keywords+' '+subtitles[t.ID]).toLowerCase()
        .includes(w.replace(/(container|image|vm)s$/,'$1').replace(/^fixes$/,'fix'))));
      matches.replaceChildren(...options.map(t=>link(t.Label,()=>go(t.ID))));
      if(!options.length) matches.append(link('No matches. Browse all tools',()=>go('tools')));
      info.textContent=quantity(options.length,'task')+' found';
    }
    q.oninput=draw;
    q.onkeydown=e=>{if(e.key==='Enter'&&options.length===1) go(options[0].ID);};
    panel('Find a task',el('div','stack',q,info,matches));
    draw();
    q.focus();
  }
  function menu(active) {
    const tabs=el('nav');
    tabs.setAttribute('aria-label','Main navigation');
    for(const [id,label] of [['results','Overview'],['inventory','Assets'],['risks','Vulnerabilities'],
      ['verify','Remediation'],['automation','Automation'],['reports','Reports'],['settings','Settings']]){
      const action=btn('',()=>go(id),label);
      if(id===active) action.setAttribute('aria-current','page');
      tabs.append(action);
    }
    function action(label,name,fn){
      const b=btn('icon-btn',fn,icon(name));
      b.setAttribute('aria-label',label);
      b.title=label;
      return b;
    }
    const theme=action('Switch theme','home',()=>{
      setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');
      paint();
    });
    function paint(){
      const dark=document.documentElement.dataset.theme==='dark';
      theme.replaceChildren(icon(dark?'sun':'moon'));
      theme.title='Use '+(dark?'light':'dark')+' theme';
      theme.setAttribute('aria-label',theme.title);
    }
    paint();
    const toggle=btn('nav-toggle',()=>{
      const open=tabs.classList.toggle('expanded');
      toggle.setAttribute('aria-expanded',String(open));
    },'Menu');
    tabs.id='navigation';
    toggle.setAttribute('aria-controls',tabs.id);
    toggle.setAttribute('aria-expanded','false');
    const logo=btn('brand',()=>go('home'),el('span','mark','K'),'Krino');
    const right=el('div','right',action('Search tasks','search',searchTasks),theme,toggle);
    $('header').replaceChildren(el('div','bar',logo,tabs,right));
    $('footer').replaceChildren(el('span','',p.snapshot_authentication?'Signature verified at export':'Unsigned snapshot'),
      el('code','','SHA-256  '+p.snapshot_sha256));
  }
  function go(id, option) {
    if (dialog.open) dialog.close();
    if (id === 'integrations') return integrations();
    if (id === 'reports') {
      exports();
      return;
    }
    menu(id);
    main.replaceChildren();
    if (s.Lab) main.append(el('div','context-strip',el('span','sample-chip',icon('lock'),s.Lab.image_id?'Isolated lab · No production approval':'Local lab replay · Unauthenticated evidence')));
    if (s.Evaluation) main.append(el('div','context-strip',
      el('span','sample-chip',icon('inventory'),'Synthetic sample · No live scans'),link('Guided tour',()=>tour(0))));
    if (s.Local) {
      main.append(el('div','context-strip',el('span','sample-chip',icon('lock'),'Local evidence · '+s.LocalOrigin+' · '+s.Actor),
        localLink('Reports','#history'),localLink('Remediation','#campaigns'),s.Role==='analyst'?localLink('New assessment','#assess/all'):null));
      if (p.comparison) {
        const c = p.comparison;
        if (s.BaselineOrigin) main.append(text('Comparison baseline · ' + s.BaselineOrigin));
        main.append(note('Changes since ' + new Date(c.previous_capture).toLocaleString(),
          (c.newly_observed || []).length + ' newly observed · ' + c.still_observed + ' retained · ' +
          (c.no_longer_observed || []).length + ' no longer observed. Absence does not prove remediation.'));
      }
    } else if (s.Role)
      main.append(
        el(
          'div',
          'context',
          icon('lock'),
          s.Tenant + ' · ' + s.Actor + ' · ' + s.Role + ' · Certificate expires ' + s.Expires,
        ),
      );
    if (s.Delegation) {
      const scope=s.Delegation;
      const target=history.slice(0,scope.revision).findLast(e=>e.subject===scope.subject);
      const finding=list.find(f=>f.id===target?.index);
      main.append(el('div','context-strip',
        text('Exception review for '+scope.sponsor+' · '+(scope.revision===history.length?'Ends '+scope.end:'Authorization used or superseded')),
        finding ? link('Review exception',()=>detail(finding)) : null));
    }
    if (s.Current) {
      const proof = p.snapshot_authentication;
      main.append(
        note(
          'Signed assessment · read only',
          'Verified ' + proof.checked_at + '. Valid no later than ' + proof.valid_until +
            '. Reload for the latest evidence. Review decisions require a fixed assessment.',
        ),
      );
    }
    if (id !== 'home' && id!=='results') main.append(btn('back', () => go('results'), icon('back'), 'Assessment results'));
    if (p.snapshot_authentication?.policy_incomplete_runs)
      main.append(
        note(
          'Policy coverage incomplete',
          p.snapshot_authentication.policy_incomplete_runs +
            ' incomplete runs across the full policy, including outside this view.',
        ),
      );
    ({ home, settings, automation, results:executive, practices:practiceReview, risks: findings, verify: remediation, inventory: coverage, scan, tools, compliance })[
      id
    ](option);
    freshnessNotice();
    window.scrollTo(0, 0);
    const heading = main.querySelector('h1');
    document.title = heading.textContent + ' · Krino';
    if (started) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
    started = true;
  }
  const subtitles = {
    practices: 'Review configuration and operations',
    tools: 'Browse by workload type',
    integrations: 'Choose inputs and check prerequisites',
    scan: s.Evaluation || s.Local ? 'Run a native check or import evidence' : 'Review workload coverage',
    risks: 'Prioritize findings',
    verify: 'Track proposed changes',
    compliance: 'Check assessment readiness',
    inventory: 'Inspect workload and engine status',
    reports: 'Print and download evidence',
  };
  function task(t) {
    return btn(
      'task',
      () => go(t.ID),
      row(el('span', 'glyph ' + t.ID, icon(t.ID==='practices'?'compliance':t.ID)), icon('arrow')),
      el('strong', '', t.Label),
      el('span', 'muted', subtitles[t.ID]),
    );
  }
  function onboarding() {
    const steps = [
      [
        'Check coverage',
        total.incomplete_runs
          ? quantity(total.incomplete_runs, 'run') +
            ' incomplete. Open the gaps before interpreting risk.'
          : 'All declared runs completed. Confirm the scope against your inventory.',
        () => go('inventory', { gaps: true }),
      ],
      [
        'Compare findings',
        'Choose an application and expand each source. Matching IDs do not prove a finding is correct.',
        () => go('risks'),
      ],
      [
        'Review proposed changes',
        s.Role
          ? 'Record ownership and evidence. Reviews never run a fix.'
          : 'This file is read-only. Tracking decisions requires a private console session.',
        () => go('verify'),
      ],
    ];
    const guide = el(
      'div',
      'stack',
      text('This assessment is based on saved evidence. The workspace never executes changes.'),
    );
    for (const [i, [label, copy, action]] of steps.entries()) {
      guide.append(
        btn(
          'step',
          action,
          el('span', 'number', i + 1),
          el('span', 'identity', el('strong', '', label), el('span', 'muted', copy)),
          icon('chevron'),
        ),
      );
    }
    guide.append(
      text('Use / to find a task, Tab to move between controls and Escape to close a dialog.'),
    );
    panel('Start here', guide);
  }

  function byApplication() {
    const groups = new Map(
      apps.map((app) => [
        app,
        { app, runs: 0, gaps: 0, assets: new Set(), findings: 0, high: 0, disputes: 0 },
      ]),
    );
    for (const r of runs) {
      const g = groups.get(r.application);
      g.runs++;
      g.assets.add(r.asset);
      if (r.status !== 'complete') g.gaps++;
      if (validity(r)) g.stale=true;
    }
    for (const f of list) {
      const g = groups.get(f.application);
      g.findings++;
      if (['High', 'Urgent'].includes(f.Level)) g.high++;
      if (f.overlap.disagreements?.length) g.disputes++;
    }
    const sorted = Array.from(groups.values()).sort(
      (a, b) => b.high - a.high || b.gaps - a.gaps || b.findings - a.findings,
    );
    const box = el('section', 'box apps');
    function draw(n) {
      box.replaceChildren(row(h2('Applications'), badge(quantity(sorted.length, 'application'))));
      for (const g of sorted.slice(0, n)) {
        const gap=!g.runs||g.gaps||g.stale||p.snapshot_authentication?.policy_incomplete_runs;
        const name = el('strong', '', g.app);
        const open = btn(
          'app-name',
          () => go('risks', { app: g.app }),
          el(
            'span',
            'identity',
            name,
            el(
              'span',
              'muted',
              quantity(g.assets.size, 'workload') + ' · ' + observed(g.findings,'finding',gap),
            ),
          ),
          icon('chevron'),
        );
        open.setAttribute('aria-label', 'Review findings for ' + g.app);
        const cover = btn(
          'coverage-link',
          () => go('inventory', { app: g.app, gaps: g.gaps > 0 }),
          badge(
            g.gaps ? quantity(g.gaps, 'incomplete run') : gap?'Check coverage':'All runs complete',
            gap ? 'gap' : 'ok',
          ),
          icon('chevron'),
        );
        cover.setAttribute(
          'aria-label',
          'Review coverage for ' + g.app + ', ' + quantity(g.gaps, 'incomplete run'),
        );
        const bar = el('progress', 'risk-bar');
        bar.max = Math.max(1, g.findings);
        bar.value = g.high;
        bar.setAttribute('aria-label', g.app + ' high or urgent findings');
        bar.setAttribute('aria-valuetext', g.high + ' of ' + g.findings);
        box.append(
          el(
            'div',
            'app-row',
            open,
            el('div', 'risk-group', el('span', '', gap&&!g.high?'Priority count unknown':g.high+' high or urgent'+(gap?' observed':'')), gap&&!g.high?null:bar),
            el('span', 'muted', quantity(g.disputes, 'disagreement')),
            cover,
          ),
        );
      }
      if (n < sorted.length) box.append(link('More applications', () => draw(n + 25)));
    }
    draw(25);
    return box;
  }

  function readiness() {
    const box = el('section', 'box stack', h2('Evidence gaps by workload'));
    const kinds = Array.from(new Set(runs.map((r) => r.kind))).sort();
    const seen = new Map(kinds.map((kind) => [kind, { gaps: 0, missing: 0 }]));
    for (const r of runs) {
      const counts = seen.get(r.kind);
      if (r.status !== 'complete') counts.gaps++;
      if (!r.source_sha256) counts.missing++;
    }
    for (const [kind, c] of seen) {
      const b = btn(
        'step',
        () => go('inventory', kind),
        el(
          'span',
          'identity',
          el('strong', '', kind),
          el(
            'span',
            'muted',
            quantity(c.gaps, 'incomplete run') + ' · ' + c.missing + ' without source hashes',
          ),
        ),
        icon('chevron'),
      );
      box.append(b);
    }
    box.append(
      text(
        'A source hash identifies bytes. Neither a hash nor run completion establishes compliance.',
      ),
    );
    return box;
  }

  const live = el('span', 'sr');
  live.setAttribute('role', 'status');
  document.body.append(live);
  function announce(message) {
    live.textContent = message;
  }
  let started = false;
  const scopes=[
    ['vulnerabilities','risks','Vulnerabilities','CVEs and exploit risks'],
    ['security','verify','Security best practices','Hardening and configuration'],
    ['practices','inventory','Vendor and industry best practices','Health and supportability'],
    ['compliance','compliance','Compliance','CIS, STIG and standards'],
  ];
  function enter(scope) {
    if(local&&(!s.Local||s.Role==='analyst')) location.assign('/local/#assess/'+scope);
    else go(scope==='vulnerabilities'?'risks':scope==='compliance'?'compliance':'practices',scope);
  }
  function illustration() {
    const ns='http://www.w3.org/2000/svg';
    const svg=document.createElementNS(ns,'svg');
    svg.setAttribute('viewBox','0 0 350 176');
    svg.setAttribute('aria-hidden','true');
    function draw(tag,attrs) {
      const v=document.createElementNS(ns,tag);
      for(const [k,x] of Object.entries(attrs)) v.setAttribute(k,x);
      svg.append(v);
    }
    for (const r of [54,77,100,123,146]) draw('circle',{cx:201,cy:88,r,opacity:.28});
    for (const [x,y] of [[78,88],[201,11],[201,165],[301,88],[132,157],[270,19]]) draw('circle',{cx:x,cy:y,r:3,fill:'currentColor'});
    draw('path',{d:'M201 28l49 19v34q0 39-49 67-49-28-49-67V47z',fill:'#105d54','stroke-width':2});
    draw('path',{d:'M201 39l39 15v27q0 32-39 55-39-23-39-55V54z',fill:'#137569'});
    draw('path',{d:'M180 85l15 15 28-31',stroke:'white','stroke-width':6,'stroke-linecap':'round','stroke-linejoin':'round'});
    return svg;
  }
  function home() {
    main.append(el('h1','welcome','What are you looking to do?'));
    const canAssess=s.Evaluation||s.Local&&s.Role==='analyst';
    const hero=btn('comprehensive',()=>canAssess?enter('all'):go('results'),
      el('span','hero-copy',el('strong','',canAssess?'Comprehensive assessment':'Assessment overview'),
        el('span','','Review vulnerabilities, configuration, operational health and compliance.'),
        el('span','cta',canAssess?'Start assessment':'View results',icon('arrow'))),illustration());
    main.append(hero,el('div','scope-label','Or choose a focus'));
    const cards=el('div','cards scope-cards');
    for(const [id,glyph,title,copy] of scopes){
      cards.append(btn('task',()=>enter(id),el('span','glyph '+glyph,icon(glyph)),
        el('span','card-text',el('strong','',title),el('span','muted',copy)),icon('chevron')));
    }
    main.append(cards);
    const heading=h2(s.Evaluation?'Explore the sample assessment':'Current assessment');
    main.append(el('div','heading',heading,link('View results',()=>go('results'))));
    metrics();
    main.append(el('div','onboard',link('Review risks',()=>go('risks')),link('Best practices',()=>go('practices')),
      link('Explore assets',()=>go('inventory')),btn('link',onboarding,'Start here',icon('arrow'))));
  }

  function group(r) {
    return r.rule.category==='hardening'?'security':r.rule.category==='compliance'?'compliance':'practices';
  }
  function unresolved(r) {
    return r.conflict || ['insufficient_evidence','assessment_error','manual_verification_required'].includes(r.status);
  }
  function metric(title,n,caption,action,tone=''){
    return btn('stat',action,el('span','',title),el('b',tone,n),el('small','',caption));
  }
  function coverageGap() {
    return !runs.length || total.incomplete_runs>0 || imageRuns.some(r=>validity(r)) ||
      !!p.snapshot_authentication?.policy_incomplete_runs;
  }
  function observed(count,label,gap){
    if(!gap)return quantity(count,label);
    return count?quantity(count,label)+' observed':label+' count unknown';
  }
  function metrics() {
    const unknown=coverageGap();
    const critical=list.filter(f=>f.Severity?.toLowerCase()==='critical').length;
    main.append(el('section','stats',
      metric('Workloads',total.assets,quantity(apps.length,'application'),()=>go('inventory')),
      metric('Critical findings',critical||(unknown?'—':0),unknown?(critical?'Observed · incomplete':'Incomplete coverage'):'Vulnerability severity',()=>go('risks','critical'),critical?'hot':''),
      metric('High priority',high.length||(unknown?'—':0),unknown?(high.length?'Observed · incomplete':'Incomplete coverage'):'High or urgent findings',()=>go('risks','priority')),
      metric('Incomplete runs',total.incomplete_runs,completed+' of '+runs.length+' complete',()=>go('inventory'),total.incomplete_runs?'warn':'')));
  }

  function imageCoverage() {
    const images = runs.filter(r => ['oci_image', 'container', 'container_image'].includes(r.kind));
    if (!images.length) return;
    const title = 'Image scanner coverage';
    const single = images.every(r => r.asset === images[0].asset);
    const box = single ? el('section', 'box stack', h2(title))
      : el('details', 'box stack', el('summary', '', title));
    box.classList.add('image-coverage');
    if (images.every(r => r.status === 'unavailable' && !r.observations))
      box.append(text('No vulnerability results are available. Inventory and configuration checks cannot establish whether an image is affected.'));
    const names = new Map([['krino','Krino'], ['trivy','Trivy'], ['grype','Grype'], ['clair','Clair']]);
    let current;
    for (const r of images.slice(0, 32)) {
      if (current !== r.asset) {
        box.append(kv(r.application, r.asset));
        current = r.asset;
      }
      const engine = names.get(r.engine) || r.engine;
      const line = el('div', 'row wrap engine-status', el('strong','',engine), state(r.status));
      const issue = validity(r);
      if (issue) line.append(badge(issue, 'gap'));
      if (r.observations) {
        const show = link(quantity(r.observations,'observation'), () => go('risks',{asset:r.asset,engine:r.engine}));
        show.setAttribute('aria-label','Review '+engine+' observations for '+r.application+' · '+r.asset);
        line.append(show);
      }
      if (r.status === 'complete' || r.observations)
        line.append(el('span','muted',r.feed ? 'Reported feed · '+r.feed : 'Feed identity unavailable'));
      box.append(line);
    }
    if (images.length > 32) box.append(text('Showing 32 of '+images.length+' image runs.'));
    box.append(link('Inspect engine evidence',()=>go('inventory')));
    main.append(box);
  }

  function executive() {
    const missing=results.filter(unresolved).length;
    const skipped=totals.not_assessed||0;
    const uncovered=practices.uncovered?.length||0;
    const workloadReview=(p.workload_checks||[]).filter(c=>!['reported','automated_pass'].includes(c.status)).length;
    const incomplete=coverageGap()||missing||uncovered||skipped;
    main.append(el('div','row wrap',el('h1','','Assessment results'),
      badge(incomplete?'Incomplete coverage':'Processed · supplied scope',incomplete?'gap':'ok')));
    main.append(text(stamp+' · '+(p.scope||'All supplied applications')));
    metrics();
    const warnings=[];
    if(total.incomplete_runs) warnings.push(quantity(total.incomplete_runs,'incomplete run'));
    if(missing) warnings.push(quantity(missing,'check')+' needing evidence or review');
    if(skipped) warnings.push(skipped+' outside profile');
    if(uncovered) warnings.push(quantity(uncovered,'workload')+' without a rule pack');
    if(p.overlap.instances_with_disagreements) warnings.push(quantity(p.overlap.instances_with_disagreements,'scanner disagreement'));
    if(warnings.length) main.append(el('div','coverage-alert',icon('risks'),el('span','',warnings.join(' · ')),link('Check coverage',()=>go('inventory'))));
    imageCoverage();
    if(p.software_review){
      const review=p.software_review;
      const expired=Date.parse(review.expires_at)<=Date.now();
      const card=el('details','box software-review',
        el('summary','',expired?'Expired software review':'Signed inventory review · '+quantity(review.notices.length,'change')),
        text('Krino verified the reviewer signature at export. This check covers the supplied observations only. The installed version and current exposure remain unverified.'),
        kv('Review expires',review.expires_at),kv('Reviewer key SHA-256',review.reviewer_spki_sha256),
        kv('Signed approval SHA-256',review.approval_sha256),kv('Previous assessment',review.previous));
      const names=new Map((p.imported_evidence?.[0]?.file_inventory?.packages||[]).map(item=>[item.id,item.purl]));
      for(const item of review.notices)card.append(kv(item.advisory,item.change.replaceAll('_',' ')+' · '+names.get(item.component)+(item.action?' · '+item.action:'')+(item.reported_fix_path?' · Reported '+item.reported_fix_path.replaceAll('_',' '):'')+(item.evidence_ref?' · '+item.evidence_ref:'')));
      for(const item of review.lifecycle||[])card.append(kv(names.get(item.component),'Reported support end · '+item.support_ends+' · '+item.reference));
      main.append(card);
    }
    for(const imported of p.imported_evidence||[]){
      const entries=Object.entries(imported.sources);
      const box=el('details','box inventory-detail',
        el('summary','', 'Imported evidence · '+quantity(entries.length,'file')+' · '+quantity(imported.packages?.length||0,'package')),
        kv(imported.file_inventory?'File digest':'Manifest',imported.manifest),text('External reports only. Source hashes identify supplied files. Feed freshness and execution are unverified.'));
      for(const [name,digest] of entries)box.append(kv(name+' SHA-256',digest));
      if(imported.statements){
        box.append(h2('Product VEX claims'),text('Unverified statements cannot suppress findings or authorize closure.'));
        for(const claim of imported.statements)box.append(kv(claim.advisory,claim.status+' · '+claim.author+' · '+claim.at));
      }
      const file=imported.file_inventory;
      if(file){
        box.append(kv('File',file.name+' · '+file.generator),kv('Inventory captured',file.inventory_at),
          kv('Inventory limits',file.gaps+' known gaps · Completeness unknown'),
          kv('Provenance','Artifact publisher unverified here. Use krino sbom verify with an independent publisher key pin.'));
        if(file.distribution||file.architecture)box.append(kv('Platform',[file.distribution,file.architecture].filter(Boolean).join(' · ')));
      }
      if(imported.packages){
        const packages=file?.packages||imported.packages;
        const names=new Map(packages.map(item=>[item.id,item.name+' '+item.version]));
        const deps=new Map(),advisories=new Map();
        for(const edge of file?.dependencies||[]){
          if(!deps.has(edge.from))deps.set(edge.from,[]);
          deps.get(edge.from).push(names.get(edge.to));
        }
        for(const finding of p.instances||[]){
          if(finding.asset!==imported.manifest)continue;
          if(!advisories.has(finding.component))advisories.set(finding.component,[]);
          advisories.get(finding.component).push(finding.advisory);
        }
        const search=el('input','');
        search.type='search';search.placeholder='Filter imported packages';search.setAttribute('aria-label',search.placeholder);
        const list=el('div','stack');
        const render=()=>{
          const rows=packages.filter(item=>[item.id,item.type,item.name,item.version,item.purl,item.licenses,advisories.get(item.id)].join(' ').toLowerCase().includes(search.value.toLowerCase()));
          list.replaceChildren(text('Showing '+Math.min(50,rows.length)+' of '+rows.length+' matching packages'));
          for(const item of rows.slice(0,50)){
            list.append(kv(item.id,item.purl||item.type+' · '+item.name+' '+item.version));
            if(item.licenses)list.append(kv('Declared licenses',item.licenses.join(', ')));
            if(item.architecture)list.append(kv('Architecture',item.architecture));
            if(item.hashes)list.append(kv('Hashes',item.hashes.join(', ')));
            if(deps.has(item.id))list.append(kv('Depends on',deps.get(item.id).join(', ')));
            if(advisories.has(item.id))list.append(kv('Reported findings',advisories.get(item.id).join(', ')));
          }
        };
        search.oninput=render;render();box.append(search,list);
      }
      main.append(box);
    }
    for(const inv of p.package_inventories||[]){
      const items=inv.packages;
      const inventory=el('details','box inventory-detail',
        el('summary','',quantity(items.length,'package')+' recorded · '+inv.platform),
        kv('Manifest',inv.manifest),kv('Image configuration',inv.config_digest),
        kv('Package list SHA-256',inv.packages_sha256),
        text(inv.gaps?quantity(inv.gaps,'inventory gap')+' · package coverage is incomplete.':'Inventory only. Vulnerability coverage is unavailable.'));
      const search=el('input','');
      search.type='search';
      search.placeholder='Filter by package, ecosystem or version';
      search.setAttribute('aria-label','Filter recorded packages');
      const rows=el('div','');
      const draw=(limit=30)=>{
        const needle=search.value.trim().toLowerCase();
        const selected=items.filter(x=>[x.type,x.name,x.version].some(v=>v.toLowerCase().includes(needle)));
        rows.replaceChildren(text(quantity(selected.length,'matching package')));
        for(const x of selected.slice(0,limit))rows.append(kv(x.type+' · '+x.name,x.version));
        if(selected.length>limit)rows.append(link('Show more',()=>draw(limit+30)));
      };
      search.oninput=()=>draw();
      draw();
      inventory.append(search,rows);
      main.append(inventory);
    }
    const areas=el('section','box stack',h2('Findings'));
    for(const [id,,title] of scopes) {
      const related=results.filter(r=>group(r)===id);
      const decided=related.filter(r=>['fail','warning','pass','approved_exception'].includes(r.status));
      const count=decided.filter(r=>['warning','fail'].includes(r.status)).length;
      const value=id==='vulnerabilities'?(list.length|| (incomplete?'Unknown':0)):decided.length?count:'No decision';
      areas.append(btn('area',()=>id==='vulnerabilities'?go('risks'):go('practices',id),
        el('span','',title),el('strong','',String(value)),icon('chevron')));
    }
    areas.append(text('Practice counts include failures and warnings. A gap never counts as a pass.'));
    const plan=el('section','box stack',h2('Priority actions'));
    const actions=actionGroups();
    for(const a of actions.slice(0,3)) plan.append(actionDetail(a));
    if(!actions.length) plan.append(text('No grouped fixes. Review unresolved evidence before deciding.'));
    plan.append(link('Open remediation',()=>go('verify')));
    main.append(el('div','split results-grid',areas,plan));
    main.append(el('div','onboard',link('Review risks',()=>go('risks')),link('Review best practices',()=>go('practices')),
      link('Inspect workload and control checks',()=>go('compliance')),link('Disagreements',()=>go('risks','dispute'))));
    if(workloadReview) main.append(text(quantity(workloadReview,'workload or control record')+' needing review.'));
    if(practices.archived||Date.now()>=Date.parse(practices.review_due)) main.append(note('Rule review required','This catalog is archived or due for review.'));
    if(practices.approval && Date.now()>=Date.parse(practices.approval.expires_at)) main.append(note('Pack expired','Review exceptions against current approvals.'));
    const breakdown=el('details','box',el('summary','','Application and engine breakdown'));
    practiceSummary(breakdown);
    const queue = el(
      'section',
      'box queue',
      row(
        h2('Review queue'),
        link('All findings', () => go('risks')),
      ),
    );
    for (const f of list.slice(0, 4)) queue.append(findingRow(f));
    if (!list.length)
      queue.append(text('No vulnerability findings reported. Review configuration checks and coverage separately.'));
    const cover = el(
      'section',
      'box',
      row(
        h2('Engine coverage'),
        badge(
          total.incomplete_runs ? total.incomplete_runs + ' incomplete' : coverageGap()?'Check validity':'All reported',
          coverageGap() ? 'gap' : 'ok',
        ),
      ),
    );
    const progress = el('progress');
    progress.max = runs.length;
    progress.value = completed;
    progress.setAttribute('aria-label', 'Complete engine runs');
    cover.append(
      el('div', 'count', el('b', '', completed), ' / ' + runs.length + ' runs complete'),
      progress,
    );
    const counts = new Map();
    for (const r of runs) {
      counts.set(r.status, (counts.get(r.status) || 0) + 1);
    }
    for (const [status, n] of counts)
      cover.append(
        row(
          el(
            'span',
            'legend',
            el('i', status === 'complete' ? 'green' : 'amber'),
            status.replaceAll('_', ' '),
          ),
          el('strong', '', n),
        ),
      );
    cover.append(link('View coverage', () => go('inventory')));
    breakdown.append(el('div','split',queue,cover),byApplication());
    main.append(breakdown);
  }
  function componentLabel(f){
    const name=f.component||'Component unknown';
    if(!f.installed||name.endsWith(':'+f.installed)||name.endsWith('@'+f.installed))return name;
    return name+' · '+f.installed;
  }
  function findingRow(f) {
    return btn(
      'finding',
      () => detail(f),
      el(
        'div',
        'identity',
        el('strong', '', f.advisory),
        el('span', 'muted', f.application + ' · ' + componentLabel(f)),
      ),
      badge(f.Level, f.Level),
      el('span', 'sources', f.engines.length + ' / ' + f.overlap.expected_engines + ' sources'),
      icon('chevron'),
    );
  }
  function page(title, sub) {
    main.append(el('h1', '', title), text(sub));
  }
  function findings(mode) {
    page(
      'Findings',
      total.incomplete_runs +
        ' incomplete runs in this assessment. A single source can still identify a real issue.',
    );
    if (s.Evaluation) main.append(link('Compare a confirmed false positive with an open finding', () =>
      panel('Disposition examples · Synthetic', note('Confirmed false positive · DEMO-099',
        'A reviewer matched the vendor backport and independently verified the installed package digest. This historical example is outside the open findings.'),
        note('Unresolved · DEMO-103', 'Two sources propose different parser versions. Missing results from other engines cannot establish a false positive.'),
        link('Inspect DEMO-103', () => detail(list.find(f => f.advisory === 'DEMO-103'))))));
    const search = input('Search findings or components');
    const app = select('All applications', apps, draw);
    const filter = select(
      'All priorities',
      ['Critical severity', 'High and urgent', 'Disagreements', 'Single source', ...order],
      draw,
    );
    if (mode?.engine) main.append(note('Reporting engine · '+mode.engine, 'Open a finding to compare all scanner observations and disagreements.'));
    if (mode?.asset) main.append(note('Workload filter', mode.asset), link('Show all workloads', () => go('risks')));
    if (mode?.app) app.value = mode.app;
    if (mode === 'critical') filter.value='Critical severity';
    if (mode === 'priority') filter.value = 'High and urgent';
    if (mode === 'dispute') filter.value = 'Disagreements';
    const items = el('section', 'box'),
      more = el('div', 'more');
    function draw(limit = 50) {
      if (typeof limit !== 'number') limit = 50;
      const set = list.filter(
        (f) =>
          (!mode?.asset || f.asset === mode.asset) &&
          (!mode?.engine || f.evidence.some(e => e.engine === mode.engine)) &&
          (!app.value || app.value === f.application) &&
          [
            f.advisory,
            f.component,
            f.asset,
            ...f.evidence.map((e) => e.source_advisory || ''),
          ].some((t) => t.toLowerCase().includes(search.value.toLowerCase())) &&
          (!filter.value ||
            f.Level === filter.value ||
            (filter.value === 'Critical severity' && f.Severity?.toLowerCase()==='critical') ||
            (filter.value === 'High and urgent' && ['Urgent', 'High'].includes(f.Level)) ||
            (filter.value === 'Disagreements' && f.overlap.disagreements?.length) ||
            (filter.value === 'Single source' && f.engines.length === 1)),
      );
      announce(quantity(set.length, 'matching finding'));
      items.replaceChildren(
        h2(quantity(set.length, 'finding')),
        ...set.slice(0, limit).map(findingRow),
      );
      more.replaceChildren();
      if (set.length > limit) more.append(link('Show more', () => draw(limit + 50)));
    }
    search.oninput = draw;
    main.append(
      el('div', 'filters', search, app, filter),
      items,
      more,
      el(
        'details',
        'box',
        el('summary', '', 'How priorities work'),
        text(
          'Urgent means critical severity, an immediate source recommendation or EPSS of at least 50%. High means high severity or EPSS of at least 10%. KEV, SSVC act, CVSS ≥ 9 or public active code with high impact also trigger urgent review. Exposure, activity, elevated privileges, broad impact, SSVC attend or CVSS ≥ 7 raise priority to at least high. Lower-severity claims with gaps, disputes or unknown severity need review. Signed false positives are listed as reviewed. Remaining claims are routine. This review order uses supplied claims and cannot establish actual exposure, reachability or business impact.',
        ),
      ),
    );
    draw();
  }
  function imageEvidence(d, r) {
    if (!r.image) return;
    const x = r.image;
    d.append(kv('Advisory validity', validity(r) || 'Within recorded dates at review'));

    for (const [key, value] of [
      ['Manifest', x.manifest], ['Platform', x.platform],
      ['Inventoried packages', String(x.package_count)], ['Inventory SHA-256', x.inventory_sha256],
      ['Scanner configuration SHA-256', x.configuration_sha256], ['Advisory database SHA-256', x.database_sha256],
      ['Advisory issued', x.database_issued_at], ['Advisory expires', x.database_expires_at],
      ['Coverage checked', p.snapshot_authentication?.checked_at],
    ]) if (value) d.append(kv(key, value));
  }
  function evidence(f, e) {
    const r = byEngine.get(JSON.stringify([f.asset, e.engine]));
    const d = el(
      'details',
      '',
      el('summary', '', e.engine + ' · ' + (e.severity || 'unknown') + ' · ' + e.run_status),
    );
    for (const [k, v] of [
      ['Source advisory', e.source_advisory || f.advisory],
      ['Observation', e.ordinal],
      ['Version', r.version],
      ['Feed', r.feed],
      ['Lineage', r.lineage],
      ['Disposition', e.disposition],
      ['Proposed change', e.proposal],
      ['Priority', e.priority],
      ['Rationale', e.rationale],
      ['Impact', e.impact],
      ['EPSS', e.epss == null ? 'Unknown' : (e.epss * 100).toFixed(2) + '%'],
      ['Source SHA-256', r.source_sha256],
    ])
      if (v) d.append(kv(k, v));
    imageEvidence(d, r);
    for (const [name, value] of Object.entries(e.context || {})) {
      if(name==='advisory_evidence'){
        for(const [field,v] of Object.entries(value))d.append(kv(field.replaceAll('_',' '),v));
      }else d.append(kv(name.replaceAll('_', ' '), String(value).replaceAll('_', ' ')));
    }
    if (s.Role === 'custodian' && s.Originals && r.source_sha256)
      d.append(download('/source/' + r.source_sha256, 'Download original JSON'));
    return d;
  }
  function intelligence(f) {
    const q=f.intelligence;
    const body=el('div','stack');
    const choices=row();
    const answer=el('div','stack');
    const roles=['Executive','Administrator','Security engineer'];
    const show=(role)=>{
      [...choices.children].forEach(b=>b.setAttribute('aria-pressed', String(b.textContent===role)));
      answer.replaceChildren();
      if(q.incident_review)answer.append(note('Incident response required',q.next_step));
      const x=f.response?.explanation;
      if(role==='Executive' && x){
        answer.append(kv('Why this matters',x.summary),kv('Why this priority',x.reason));
        if(x.advice)answer.append(kv('Temporary protection if affected',x.advice.protect));
        answer.append(kv('Recommended action',x.next));
        if(x.advice)answer.append(kv('Repair to test if affected',x.advice.repair));
        const context=el('details','box',el('summary','','Exposure, delays and verification'),
          kv('Application',x.application),kv('If deferred',x.delay));
        if(x.conditions_text)context.append(kv('Access conditions',x.conditions_text));
        if(x.verification)context.append(kv('Functional checks',x.verification));
        answer.append(context);
      } else if(role==='Executive'){
        answer.append(kv('Applicability',q.applicability),kv('Possible impact',q.consequence),
          kv('If deferred',q.incident_review?'The incident may continue. Escalate now.':f.signed_decision?'Review the disposition again at expiry.':'Exposure remains unresolved until the evidence or affected build changes.'),
          kv('Next step',q.next_step));
      } else if(role==='Administrator'){
        const fix=f.response?.correction;
        if(fix){
          answer.append(kv('Recommended remediation',fix.status+' · '+fix.package+' '+fix.installed+(fix.target?' → '+fix.target:'')),
            kv('Why',fix.basis),kv('Inputs to review',fix.definition),kv('Change',fix.change),kv('Compatibility',fix.impact),
            kv('Temporary protection',fix.protect),kv('Candidate checks',fix.test),kv('Rollback',fix.recovery));
          if(fix.preview)answer.append(kv('Untested edit',fix.preview.name+' · byte '+fix.preview.byte_offset+' · '+fix.preview.before+' → '+fix.preview.after),
            kv('Input SHA-256',fix.preview.sha256),kv('Proposed SHA-256',fix.preview.candidate_sha256));
        }
        if(x)answer.append(kv('Review',x.reason),kv('Next step',x.next),kv('Protections to consider',f.response.recommendations.join(' ')));
        const m=p.maintenance?.[f.asset];
        answer.append(kv('Reported proposal',f.proposal||'No agreed change'),kv('Reported options',q.reported_options?.join(', ').replaceAll('_',' ')||'Check vendor patch, supported backport and upgrade options.'),
          kv('Planning',m?m.owner+' · '+m.window_start+' to '+m.window_end+' · '+m.restart:'Assign an owner, reserve a window and confirm restart requirements.'),
          kv('Recovery',m?.rollback_ref||'Preserve the baseline and test restoration before a change.'),
          kv('Verification',q.verification));
      } else {
        if(x)answer.append(kv('Public research',[x.source,x.limit,p.research_notice,p.public_research?.records?.[f.advisory]?.sha256].filter(Boolean).join(' · ')||'No matched source'));
        const c=q.conditions;
        answer.append(kv('Mechanism',q.mechanism),kv('Evidence',q.confidence),
          kv('Function use',q.function_use_reported?'Reported':'Unconfirmed'),
          kv('Reachability',q.reachability_reported?'Reported reachable':'Check source evidence'),
          kv('In the wild',q.exploitation_reported?'Reported':'Unknown'),
          kv('Local compromise',q.incident_review?'Investigate the incident evidence':'Unconfirmed'),
          kv('Prerequisites',c?c.attack_vector+' access · '+c.privileges_required+' privileges · interaction '+c.user_interaction:'No single supported CVSS vector'),
          kv('Potential effects',c?'Confidentiality '+c.confidentiality+' · integrity '+c.integrity+' · availability '+c.availability:'Unknown'),
          text('Package presence and process activity cannot establish function use or compromise.'));
      }
    };
    for(const role of roles)choices.append(btn('perspective',()=>show(role),role));
    choices.classList.add('perspectives');
    body.append(choices,answer);
    show('Executive');
    return body;
  }
  function detail(f) {
    const body = el(
      'div',
      'stack',
      row(badge(f.Level, f.Level), el('strong', '', f.application)),
      kv('Component',componentLabel(f)),
      f.response?.direction?kv('Response',f.response.direction):null,
      f.intelligence ? intelligence(f) : null,
      el('details','box',el('summary','','Priority factors and coverage'),
        text(f.Reasons.join(' ')),kv('Workload', f.asset),kv('Severity', f.Severity),
        kv('Reporting engines', f.engines.length + ' of ' + f.overlap.expected_engines),
        kv('Complete checks', (f.overlap.complete_engines??0)+' of '+f.overlap.expected_engines)),
    );
    if(s.Lab)body.append(note('Vendor advisory',f.evidence[0].impact),kv('Scope','Installed trust bundle only. Network reachability and local compromise remain unknown.'));
    if (f.overlap.shared_lineages)
      body.append(kv('Shared intelligence', f.overlap.shared_lineages.join(', ')));
    if (f.signed_decision) body.append(kv('Review reference', f.signed_decision.evidence_ref));
    const external=p.imported_evidence?.find(item=>item.manifest===f.asset);
    if(external){
      body.append(text('Imported evidence · No live verification. Check vendor applicability and the workload configuration before acting.'));
      const names=[f.advisory,...f.evidence.map(e=>e.source_advisory).filter(Boolean)];
      for(const claim of external.statements||[])if(names.includes(claim.advisory)){
        body.append(note('Unverified product VEX · '+claim.status,claim.author+' · '+claim.at+' · Check applicability independently. This claim does not override scanner evidence.'));
      }
    }
    body.append(h2('Scanner evidence'), ...f.evidence.map((e) => evidence(f, e)));
    if (s.Local) body.append(download(s.ReportRoot + '/source.json', 'Download stored evidence'));
    if (s.Evaluation) body.append(download('/sample.json', 'Original sample evidence'));
    if (f.conflicting_proposals)
      body.append(note('Conflicting fixes', 'Resolve the disagreement before proposing a change.'));
    if (f.proposal) body.append(h2('Proposed change'), kv('Reported version',f.proposal),
      text('A scanner proposal alone does not establish vendor support or compatibility.'), workflow(f));
    const index=(p.campaigns||[]).findIndex(c=>c.finding_indices.includes(f.id));
    if(index>=0)body.append(link('Review campaign',()=>go('verify',index)));
    if(f.proposal){
      const opts=f.intelligence?.reported_options||[];
      const compare=el('details','',el('summary','','Compare remediation options'),
        kv('Reported fix',f.proposal),kv('Evidence',opts.length?opts.join(', ').replaceAll('_',' '):'Confirm vendor support and applicable stream.'),
        kv('Other options','A supported backport or temporary mitigation needs separate evidence and approval.'),
        kv('Test remediation',s.Lab?'Inspect the exact candidate and recovery observations in Remediation.':'Use a separate approved lab. No package installation is available in this dashboard.'),
        kv('Prepare deployment','Unavailable. Requires independent verification and release approval.'));
      body.append(compare);
    }
    if(s.Lab)body.append(link('Review validation results',()=>go('verify')));
    panel(f.advisory, body);
  }
  const caseEvents = new Map();
  function addEvent(e) {
    if (!caseEvents.has(e.index)) caseEvents.set(e.index, []);
    caseEvents.get(e.index).push(e);
  }
  history.forEach(addEvent);
  const labels = {
    assign: 'Owner and deadline set',
    request: 'Awaiting review',
    approve: 'Approved for testing',
    reject: 'Changes requested',
    exception: 'Exception requested',
    grant: 'Temporary exception',
    decline: 'Exception declined',
    expired: 'Exception expired',
    evidence: 'Closure under review',
    return: 'Evidence returned',
    close: 'Closed by review',
    reopen: 'Reopened',
  };
  function caseInfo(f) {
    const events = caseEvents.get(f.id) || [];
    const assigned = events.findLast((e) => e.action === 'assign');
    const last = events.findLast((e) => e.action !== 'assign');
    const today = new Date().toISOString().slice(0, 10);
    const status =
      last?.until && ['grant', 'exception'].includes(last.action) && today > last.until
        ? 'expired'
        : last?.action;
    const overdue = assigned && today > assigned.due && status !== 'close';
    return { events, assigned, last, status, overdue, today };
  }
  function workflow(f) {
    const { events, assigned, last, status, overdue, today } = caseInfo(f);
    const box = el(
      'div',
      'stack',
      text(
        'Decisions track human review. They never execute a fix, suppress an observation or prove remediation.',
      ),
    );
    if (assigned)
      box.append(
        kv('Owner', assigned.owner),
        kv(overdue ? 'Overdue since' : 'Due date', assigned.due + ' UTC'),
      );
    if (status) box.append(kv('Status', labels[status]));
    if (status === 'grant') box.append(kv('Exception through', last.until + ' UTC'));
    const limit=s.ExceptionDays?.[f.id];
    const policyEnd=start=>new Date(Date.parse(start+'T00:00:00Z')+(limit-1)*86400000).toISOString().slice(0,10);
    const requested=events.findLast(e=>e.action==='exception');
    const outsideLimit=limit!==undefined&&['grant','exception'].includes(status)&&
      (!limit||!requested||last.until>policyEnd(new Date(requested.at).toISOString().slice(0,10)));
    if(limit!==undefined)box.append(kv('Exception limit',limit?quantity(limit,'UTC day')+' including the request date':'No new exceptions permitted'));
    if(outsideLimit)box.append(note('Exception needs review','The recorded period exceeds current policy. Decline a pending request or reopen an existing grant.'));
    if (events.length) {
      const log = el('details', '', el('summary', '', quantity(events.length, 'audit event')));
      for (const e of events.slice().reverse()) {
        const entry = el(
          'div',
          'audit',
          el('strong', '', labels[e.action]),
          text(e.actor + ' · ' + e.at),
          el('p', '', e.reason),
        );
        if (e.delegated_by) entry.append(kv('Delegated by',e.delegated_by));
        if (e.owner) entry.append(kv('Owner', e.owner), kv('Due', e.due));
        if (e.until) entry.append(kv('Through', e.until));
        if (e.evidence) entry.append(kv('Evidence SHA-256', e.evidence));
        log.append(entry);
      }
      box.append(log);
    }
    if(f.intelligence?.incident_review){
      box.append(note('Incident response required','Remediation review is on hold for this observation.'));
      return box;
    }
    if (!s.Role) return box;
    const analyst = s.Role === 'analyst',
      reviewer = s.Role === 'approver';
    const owner = assigned?.owner === s.Actor;
    const open = !status || ['reject', 'reopen', 'expired', 'decline'].includes(status);
    const options = [];
    if (analyst && !['request', 'exception', 'evidence', 'close'].includes(status))
      options.push(['assign', 'Set owner and due date']);
    if (analyst && (!assigned || owner) && open)
      options.push(['request', 'Request testing review']);
    if (analyst && owner && open && limit!==0) options.push(['exception', 'Request a temporary exception']);
    if (analyst && owner && ['approve', 'return'].includes(status))
      options.push(['evidence', 'Submit closure evidence']);
    const delegated=s.Role==='delegate'&&status==='exception'&&history.length===s.Delegation?.revision&&
      s.Delegation.subject===Subjects[f.id]&&history.findLast(e=>e.subject===s.Delegation.subject)?.index===f.id&&
      last.actor!==s.Delegation.sponsor&&assigned?.owner!==s.Delegation.sponsor;
    if ((reviewer||delegated) && last?.actor !== s.Actor && !owner) {
      if (status === 'request')
        options.push(['approve', 'Approve for testing'], ['reject', 'Request changes']);
      if (status === 'exception') {
        if(!outsideLimit)options.push(['grant','Grant through '+last.until]);
        options.push(['decline','Decline exception']);
      }
      if (status === 'evidence')
        options.push(['close', 'Confirm reviewed closure'], ['return', 'Return evidence']);
    }
    if ((analyst || reviewer) && ['request', 'exception', 'grant', 'close'].includes(status))
      options.push(['reopen', 'Reopen review']);
    if (status === 'evidence')
      box.append(
        kv('Evidence SHA-256', last.evidence),
        text('Review the separately protected artifact and compare its SHA-256 before confirming.'),
      );
    if (!options.length) return box;
    const choice = el('select');
    if(options.some(([name])=>name==='assign')&&!assigned){
      box.append(link('Assign campaign task',()=>{
        choice.value='assign';
        update();
        form.querySelector('select')?.focus();
      }));
    }
    for (const [value, label] of options) choice.add(new Option(label, value));
    const form = el('div', 'stack');
    const field = (label, control) => {
      // The visible, wrapping label must also be the accessible name.
      control.removeAttribute('aria-label');
      return el('label', 'field', label, control);
    };
    function update() {
      const action = choice.value;
      const reason = input('Describe the decision without secrets');
      reason.type = 'text';
      reason.maxLength = 256;
      const ownerField = select('Choose an analyst', s.Analysts || []);
      const date = input('UTC date');
      date.type = 'date';
      date.min = today;
      const evidence = input('64 lowercase hex digits');
      evidence.maxLength = 64;
      form.replaceChildren();
      if (action === 'assign') {
        ownerField.value = assigned?.owner || s.Actor;
        form.append(field('Owner', ownerField), field('Due date (UTC)', date));
      }
      if (action === 'exception') {
        if(limit>0)date.max=policyEnd(today);
        form.append(field('Exception through (UTC)', date));
      }
      if (action === 'evidence' || action === 'close')
        form.append(field('Independent evidence SHA-256', evidence));
      const message = el('span', 'warn');
      message.setAttribute('role', 'alert');
      const submit = btn(
        'primary',
        async () => {
          const data = {
            index: f.id,
            subject: Subjects[f.id],
            action,
            reason: reason.value.trim(),
            revision: history.length,
            digest: p.snapshot_sha256,
          };
          if (!data.reason || new TextEncoder().encode(data.reason).length > 256) {
            message.textContent = 'Give a reason of up to 256 bytes.';
            reason.focus();
            return;
          }
          if (action === 'assign' || action === 'exception') {
            if (!date.value || !date.checkValidity()) {
              message.textContent = date.max?'Choose a date from today through '+date.max+' UTC.':'Choose today or a future date.';
              date.focus();
              return;
            }
            if (action === 'assign') {
              if (!ownerField.value) {
                message.textContent = 'Choose an analyst.';
                ownerField.focus();
                return;
              }
              data.owner = ownerField.value;
              data.due = date.value;
            } else data.until = date.value;
          }
          if (['grant', 'decline'].includes(action)) data.until = last.until;
          if (['evidence', 'close'].includes(action)) {
            data.evidence = evidence.value.trim();
            if (
              !/^[a-f0-9]{64}$/.test(data.evidence) ||
              /^0+$/.test(data.evidence) ||
              (action === 'close' && data.evidence !== last.evidence)
            ) {
              message.textContent = 'Supply the matching evidence digest.';
              evidence.focus();
              return;
            }
          }
          submit.disabled = choice.disabled = true;
          try {
            const res = await fetch(s.Local ? s.DecisionURL : '/decision', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'X-Krino-Intent': s.Local ? 'local' : 'review' },
              body: JSON.stringify(data),
            });
            if (!res.ok) throw Error();
            const saved = await res.json();
            history.push(saved);
            addEvent(saved);
            dialog.close();
            go('verify');
            announce('Decision recorded. ' + labels[action] + '.');
          } catch {
            message.textContent = 'Decision could not be confirmed. Reload before retrying.';
          }
        },
        'Record decision',
      );
      form.append(field('Reason', reason), submit, message);
    }
    choice.onchange = update;
    box.append(field('Next step', choice), form);
    update();
    return box;
  }
  function scopeKey(f) {
    const x=f.package_scope;
    return JSON.stringify(x?[x.ecosystem,x.distribution,x.platform,x.stream]:[f.asset]);
  }
  function scopeLabel(f) {
    const x=f.package_scope;
    return x?[x.ecosystem,x.distribution,x.platform,x.stream].join(' · '):'Package scope unconfirmed';
  }
  function changePlan(target, print) {
    if (p.shared_changes?.length) {
      const box = el('section', 'box stack', h2('Shared changes'),
        text('Ranked by urgent instances, then potential reach. These estimates overlap the application totals. Confirm compatibility before testing.'));
      for (const a of p.shared_changes) {
        const body = el(print ? 'section' : 'details', '',
          el(print ? 'h3' : 'summary', '', a.change + ' · ' + quantity(a.instances, 'instance') +
            ' · ' + a.urgent + ' urgent'),
          text(a.component + ' ' + a.installed + ' · ' + quantity(a.assets, 'workload') +
            ' · ' + (a.advisories.length === 1 ? '1 distinct advisory' : a.advisories.length + ' distinct advisories')),
          text(scopeLabel(a)),text(a.applications.join(' · ')));
        if (!print) body.addEventListener('toggle', () => {
          if (!body.open || body.querySelector('button')) return;
          for (const f of list)
            if (scopeKey(f)===scopeKey(a) && !f.intelligence?.incident_review && f.intelligence?.confidence!=='conflicting' && f.proposal === a.change && f.component === a.component && f.installed === a.installed &&
                !f.overlap.disagreements?.length && f.overlap.complete_engines === f.overlap.expected_engines)
              body.append(link(f.application + ' · ' + f.asset + ' · ' + f.advisory, () => detail(f)));
        });
        box.append(body);
      }
      target.append(box);
    }
    if (p.review_order_withheld) target.append(text('Use the full portfolio for review prerequisites.'));
    if (p.review_order?.length) {
      const steps = el(print ? 'section' : 'details', 'box',
        el(print ? 'h2' : 'summary', '', 'Review prerequisites'),
        text('Check earlier waves first. Each workload still needs separate review.'));
      for (const r of p.review_order)
        steps.append(kv('Wave ' + r.wave + ' · ' + r.application,
          r.asset + (r.requires?.length ? ' after ' + r.requires.join(', ') : '')));
      target.append(steps);
    }
  }
  function actionGroups() {
    const grouped=new Map();
    function add(key,title,priority,item) {
      if(!grouped.has(key)) grouped.set(key,{title,priority,items:[],assets:new Set(),apps:new Set()});
      const g=grouped.get(key);
      g.items.push(item);
      g.assets.add(item.asset);
      g.apps.add(item.application);
      if(order.indexOf(priority)<order.indexOf(g.priority)) g.priority=priority;
    }
    for(const f of list) {
      if(f.intelligence?.incident_review||f.intelligence?.confidence==='conflicting'||!f.proposal||f.signed_decision||f.conflicting_proposals||f.overlap.disagreements?.length||
        f.overlap.complete_engines!==f.overlap.expected_engines) continue;
      add(JSON.stringify(['fix',scopeKey(f),f.proposal,f.component,f.installed]),f.proposal,f.Level,f);
    }
    for(const r of results) {
      if(r.conflict||!['fail','warning'].includes(r.status)) continue;
      const rule=r.rule;
      add(JSON.stringify(['rule',rule.action,rule.evidence,rule.expect]),rule.action,r.priority,r);
    }
    return [...grouped.values()].sort((a,b)=>order.indexOf(a.priority)-order.indexOf(b.priority)||
      b.apps.size-a.apps.size||b.assets.size-a.assets.size||b.items.length-a.items.length);
  }
  function actionDetail(a) {
    const first=a.items[0];
    const d=el('details','action',el('summary','',badge(a.priority,a.priority),a.title,
      el('small','',quantity(a.assets.size,'workload')+' · '+quantity(a.apps.size,'application'))));
    d.ontoggle=()=>{
      if(!d.open||d.childElementCount>1) return;
      d.append(kv('Applications',[...a.apps].join(', ')),kv('Workloads',[...a.assets].join(', ')));
      if(first.rule) {
        const explain=field=>[...new Set(a.items.map(r=>r.rule[field]))].join(' ');
        d.append(kv('Why it matters',explain('consequence')),kv('Expected benefit','Address the recorded deviation for '+[...new Set(a.items.map(r=>r.rule.title))].join(', ')),
          kv('Change impact',explain('impact')),kv('Verification',explain('verify')));
      } else {
        const count=new Set(a.items.map(f=>f.advisory)).size;
        d.append(kv('Why it matters',first.component+' '+first.installed+' · '+first.Reasons.join(' ')),
          kv('Expected benefit','May resolve '+(count===1?'1 distinct advisory':count+' distinct advisories')+' across '+quantity(a.items.length,'instance')+'.'),
          kv('Change impact','Check dependency compatibility, restart requirements and downtime.'),
          kv('Verification','Test the candidate, retain a rollback copy and repeat the assessment with equivalent coverage. Require independent closure evidence.'));
      }
      for(const item of a.items) d.append(item.rule?practiceDetail(item):findingRow(item));
    };
    return d;
  }
  function coordinated() {
    const groups=actionGroups();
    const box=el('section','box stack',h2('Priority actions'),
      text('Grouped by change and ranked by urgency, then reach. Review exceptions, approval and rollback before acting.'));
    const shared=el('input');
    shared.type='checkbox';
    const rows=el('div','');
    function draw(end=15){
      const shown=groups.filter(g=>!shared.checked||g.apps.size>1);
      rows.replaceChildren(...shown.slice(0,end).map(actionDetail));
      if(!shown.length) rows.append(text('No eligible groups. Inspect conflicts and coverage in the review queue.'));
      if(shown.length>end) rows.append(link('Show more actions',()=>draw(end+15)));
    }
    shared.onchange=()=>draw();
    box.append(el('label','',shared,' Across multiple applications only'),rows);
    draw();
    main.append(box);
  }
  // A local projection of the server-filtered decision history. No new
  // request or credential fields are needed to inspect authorized events.
  function decisionSearch(){
    const box=el('details','box stack',el('summary','','Search decision history'));
    const query=input('Search by actor, owner, application, advisory or reason');
    const action=select('All decisions',Object.values(labels));
    const rows=el('div','stack');
    const count=text();
    count.setAttribute('aria-live','polite');
    const byID=new Map(list.map(f=>[f.id,f]));
    function draw(limit=20){
      const term=query.value.trim().toLowerCase();
      const matches=history.filter(e=>{
        const f=byID.get(e.index);
        return (!action.value||labels[e.action]===action.value)&&
          [e.actor,e.owner,e.delegated_by,e.reason,e.at,e.subject,e.evidence,f?.application,f?.advisory,f?.component]
            .some(v=>v&&v.toLowerCase().includes(term));
      }).reverse();
      count.textContent=quantity(matches.length,'matching event');
      rows.replaceChildren();
      for(const e of matches.slice(0,limit)){
        const f=byID.get(e.index);
        const row=el('div','audit',el('strong','',labels[e.action]),text(e.actor+' · '+e.at),el('p','',e.reason));
        if(e.delegated_by)row.append(kv('Delegated by',e.delegated_by));
        if(e.owner)row.append(kv('Owner',e.owner),kv('Due',e.due));
        if(e.until)row.append(kv('Through',e.until));
        if(f)row.append(link(f.application+' · '+f.advisory,()=>detail(f)));
        rows.append(row);
      }
      if(matches.length>limit)rows.append(link('Show more events',()=>draw(limit+20)));
    }
    query.oninput=action.onchange=()=>draw();
    box.append(text('This assessment only. Search stays in this tab.'),query,action,count,rows);
    draw();
    return box;
  }
  function settings(){
    page('Settings','Review access and configure available integrations.');
    const options=el('section','box stack',kv('Access',s.Role||'Read-only export'),
      kv('Evidence',p.snapshot_authentication?'Signed at export':'Unsigned'),
      link('All tools',()=>go('tools')));
    if (s.BrowserUntil) {
      const message=el('p','muted','Signing out here will not sign you out of your identity provider.');
      message.setAttribute('role','status');
      const end=btn('quiet',async()=>{
        end.disabled=true;
        try {
          const r=await fetch('/sign-out',{method:'POST',credentials:'same-origin',redirect:'error',headers:{'X-Krino-Intent':'sign-out'}});
          if (r.status!==204) throw new Error();
          location.replace('/sign-in');
        } catch {
          message.textContent='Could not confirm sign-out. Close this browser profile or retry.';
          end.disabled=false;
        }
      },'Sign out of Krino');
      options.append(kv('Session expires',s.BrowserUntil),end,message);
    }
    if(s.DirectoryUntil) options.append(kv('Directory check valid until',s.DirectoryUntil));
    if(s.Credential) options.append(kv('Authentication',s.Credential));
    if(s.Role&&!s.Current) options.append(decisionSearch());
    if(local)options.append(localLink('My assessments','#history'),link('Integrations',integrations));
    main.append(options);
  }
  function automation(){
    page('Automation','No execution credentials are available to this dashboard.');
    main.append(el('section','box stack',h2('Infrastructure providers'),
      kv('Mode','Advisory by default. Autonomous changes are disabled.'),
      kv('Ansible Runner','The CLI supports signed preflight and a fixed, assisted certifi lab. No connected dashboard worker.'),
      kv('Assisted lab','Requires rootless Podman, a reviewed lab image and an independent one-use permit. Run krino rehearse in a private terminal for scope.'),
      kv('AWX and Red Hat AAP','Unavailable. Requires a reviewed controller integration and scoped template credentials.'),
      kv('GitOps and cloud','Unavailable. Requires approved provider adapters.'),
      link('Review campaigns',()=>go('verify'))));
    if(s.Local&&s.Role==='analyst'){
      const file=el('input','');file.type='file';file.accept='.json';
      const output=el('div','stack');output.setAttribute('aria-live','polite');
      const review=btn('quiet',async()=>{
        output.replaceChildren();
        const doc=file.files[0];
        if(!doc?.size||doc.size>4096){output.append(text('Choose a non-empty observations file up to 4 KiB.'));return;}
        review.disabled=true;file.disabled=true;
        try{
          const response=await fetch('/local/lab-review',{method:'POST',
            headers:{'Content-Type':'application/json','X-Krino-Intent':'local'},body:doc});
          if(!response.ok)throw Error('Cannot verify lab input');
          const result=await response.json();
          output.append(text('Unverified replay · Independent execution and workload identity are unconfirmed.'),proofPanel(result));
        }catch{
          output.append(text('Review blocked. Check session, observation format, pinned artifacts and recovery evidence.'));
        }finally{review.disabled=false;file.disabled=false;}
      },'Review lab observations');
      file.onchange=()=>output.replaceChildren();
      main.append(el('section','box stack',h2('Inspect a separate lab trial'),
        text('Authorized certifi observations.json only. Rechecks the recorded test outcomes locally. No changes, saved decisions or verification of this assessment.'),
        el('label','', 'Lab observations',file),review,output));
    }
  }
  function proofPanel(lab=s.Lab){
    const blocked=lab.failed_checks.length>0, run=lab.observations;
    const grid=el('div','proof-grid');
    const box=el('section','box stack proof',row(h2('Certifi upgrade'),badge(blocked?'Blocked':'Checks passed',blocked?'gap':'ok')),
      text('Disposable Python client · Two trust-root withdrawals · Production deployment disabled'),grid);
    const detail=el('details','',el('summary','','Review validation results'),
      kv('Verifier SHA-256',run.suite),
      kv('Authorization',lab.image_id?'One-use lab permit':'Local evidence replay. No authenticated worker receipt.'));
    const policy=s.Lab&&p.coverage.find(run=>run.engine==='root-policy');
    if(policy)detail.append(kv('Advisory scope',policy.feed),kv('Observations SHA-256',policy.source_sha256));
    if(lab.image_id)detail.append(kv('Worker image',lab.image_id));
    run.probes.forEach((probe,i)=>{
      const phase=['Baseline','Candidate','Rollback'][i], event=run.events[i];
      grid.append(el('div','proof-phase',
        el('strong','',phase+' · '+probe.version),
        el('div','proof-value',String(probe.advisories.length),el('span','muted',' / 2 affected roots')),
        text((probe.service?'Health check passed':'Health check failed')+' · '+(probe.median_ns/1e6).toFixed(2)+' ms median')));
      detail.append(h2(phase),kv('Installation',(event.duration_ns/1e9).toFixed(2)+' s'),
        kv('Configuration',probe.configuration===run.probes[0].configuration?'Matches baseline':'Changed'),
        kv('Bundle API',probe.api?'Passed':'Failed'),kv('Dependencies',probe.dependencies?'Passed':'Failed'),
        kv('Wheel SHA-256', event.wheel),kv('Bundle SHA-256',probe.pem_sha256));
    });
    if(blocked)box.append(note('Review required',lab.failed_checks.join(' · ')));
    box.append(text('Rollback restored the affected baseline inside the temporary environment. The four vulnerability engines did not run. Other advisories remain unassessed.'),detail);
    return box;
  }
  function campaigns(selected){
    if(!p.campaigns?.length)return;
    const box=el('section','box stack',h2('Campaigns'),text('Review in dependency order. Security urgency stays separate from operational risk. These plans never authorize changes.'));
    const indexed=new Map(list.map(f=>[f.id,f]));
    const rows=el('div','stack');
    function draw(limit){
      rows.replaceChildren();
      for(const c of p.campaigns.slice(0,limit)){
        const d=el('details','campaign',el('summary','',badge(c.security_priority,c.security_priority),' Wave '+c.wave+' · '+c.action));
        d.ontoggle=()=>{
          if(!d.open||d.childElementCount>1)return;
          const states=c.finding_indices.map(id=>caseInfo(indexed.get(id)));
          const count=status=>states.filter(item=>item.status===status).length;
          d.append(kv('Campaign ID',c.id),kv('Progress',count('approve')+' approved for testing · '+count('close')+' closed by review · '+states.filter(item=>item.overdue).length+' overdue'),
            kv('Software',scopeLabel(c)),kv('Change risk',c.change_risk+' · '+c.change_reasons.join(' ')),
            kv('Scope',quantity(c.workloads.length,'workload')+' · '+c.advisories.length+' distinct advisories · '+quantity(c.finding_indices.length,'instance')));
          if(c.validation)d.append(kv('Validation',c.validation),kv('Approval',c.approval));
          if(c.requires?.length)d.append(kv('Review first',c.requires.join(', ')));
          if(c.window_start){
            d.append(kv('Window',c.window_start+' to '+c.window_end));
            if(Date.parse(c.window_end)<=Date.now())d.append(note('Hold','This window has expired. Confirm a new schedule.'));
          }
          if(count('grant'))d.append(note('Exception active','Review the affected instances and expiration dates before testing.'));
          if(count('expired'))d.append(note('Exception expired','Reassess the affected instances.'));
          for(const hold of c.holds||[])d.append(note('Hold',hold));
          for(const id of c.finding_indices){
            const f=indexed.get(id),info=caseInfo(f);
            d.append(kv(f.application+' · '+f.asset,(info.assigned?.owner||p.maintenance?.[f.asset]?.owner||'Unassigned')+
              (info.assigned?' · due '+info.assigned.due:'')+' · '+(labels[info.status]||'Needs review')+
              (info.last?.until?' through '+info.last.until:'')),findingRow(f));
          }
        };
        rows.append(d);
      }
      if(limit<p.campaigns.length)rows.append(link('Show more campaigns',()=>draw(limit+20)));
    }
    if(Number.isInteger(selected) && p.campaigns[selected]){
      const campaign=p.campaigns[selected];
      box.append(text('Selected campaign · '+campaign.action),...campaign.finding_indices.slice(0,20).map(id=>findingRow(indexed.get(id))));
    }
    draw(20);
    box.append(rows);
    main.append(box);
  }
  function imagePlans(selected) {
    const images = new Map();
    for (const run of runs) {
      if (!['container','container_image','oci_image'].includes(run.kind) || !/^sha256:[a-f0-9]{64}$/.test(run.asset)) continue;
      if (!images.has(run.asset)) images.set(run.asset,new Set());
      images.get(run.asset).add(run.application);
    }
    const box = el('details','box stack',el('summary','','Remediate a container image'));
    const body = el('div','stack');
    const picker = select('Select an image digest',[...images.keys()],draw);
    picker.style.maxWidth='100%';
    if (images.has(selected?.asset)) picker.value=selected.asset;
    box.append(text('Compare options before requesting an isolated build. Only approved lab recipes run outside the dashboard.'));
    if (images.size) box.append(picker);
    box.append(body);
    const strategies = [
      ['Vendor security update','Prefer a supported backport on the same software stream.','Check the vendor advisory and package signature.','Low to moderate'],
      ['Targeted OS package update','Retain the application release.','Check dependent packages, ABI and service startup.','Moderate'],
      ['Application dependency update','Limit the lockfile delta and review transitive changes.','Test the API, licenses and dependency resolution.','Moderate'],
      ['Base image replacement','Move to a maintained platform digest.','Retest runtime libraries, user, paths and entrypoint.','High'],
      ['Application upgrade','Adopt a maintained application release.','Check data migrations and client compatibility.','High'],
      ['Current-version repair','Retain the release with an upstream fix.','Confirm support and retest pinned dependencies.','Moderate'],
      ['Reviewed custom patch','Organization maintains the patch. Vendor support may change.','Require independent source, build and security review.','High'],
      ['Component removal','Eliminate an unused dependency.','Prove it is unused and test optional features.','Moderate'],
      ['Compensating control','Reduce exposure while the vulnerability remains open.','Test enforcement and monitor for drift.','Context dependent'],
      ['Time-limited exception','Accept residual risk without reducing it.','Require an owner, approval and expiry.','Context dependent']
    ];
    function draw() {
      body.replaceChildren();
      const id=picker.value;
      if (!images.has(id)) {
        body.append(text('Select a digest from an assessment or supply an authorized image and inventory through the assessment workflow.'));
        return;
      }
      const findings=list.filter(f=>f.asset===id);
      body.append(kv('Applications',[...images.get(id)].join(', ')),link(quantity(findings.length,'finding'),()=>go('risks',{asset:id})));
      const fixes=new Map();
      for(const f of findings){
        const key=f.proposal||'No agreed fix';
        if(!fixes.has(key))fixes.set(key,new Set());
        fixes.get(key).add(f.advisory);
      }
      for(const [change,ids] of fixes)body.append(kv(change,[...ids].join(', ')));
      body.append(text('Planning guidance only. Confirm applicability and vendor support for every affected component.'));
      for(const [title,benefit,test,risk] of strategies){
        body.append(el('details','image-option',el('summary','',title),text(benefit),kv('Testing',test),kv('Indicative change risk and effort',risk)));
      }
      body.append(text('Keep the original digest and a separate data recovery plan. Test each application profile independently. Use krino image-review to verify signed lab results offline. No production deployment.'));
    }
    draw();
    main.append(box);
  }
  function remediation(selected) {
    page('Remediation','Review and test proposed changes. No changes are executed here.');
    if(s.Local||s.Evaluation)main.append(localLink('All saved remediation tasks','#campaigns'));
    if (s.Local) main.append(note('Local review only', 'Separate analyst and reviewer keys record decisions. Closure is a human attestation.'));
    else if (!s.Lab && !s.Evaluation && !s.Role) main.append(note('Read-only export','A certificate-authenticated session is required to request or approve testing.'));
    if(s.Lab)main.append(proofPanel());
    imagePlans(selected);
    campaigns(selected);
    coordinated();
    if(s.Evaluation) main.append(rehearsal());
    const plans=el('details','box',el('summary','','Shared changes and dependencies'));
    changePlan(plans,false);
    for(const a of p.proposals||[]) plans.append(kv(a.application,a.change+' · '+quantity(a.instances,'instance')));
    main.append(plans);
    const panel = el('section', 'box', h2('Review status'));
    const all = list.filter((f) => f.proposal || f.conflicting_proposals);
    const scope = select(
      'All review states',
      ['Overdue', 'Unassigned', 'Exceptions', 'Awaiting decision', 'Closed by review'],
      () => draw(50),
    );
    main.append(el('div', 'filters', scope));
    function draw(end) {
      const pending = all.filter((f) => {
        const { assigned, status, overdue } = caseInfo(f);
        switch (scope.value) {
          case 'Overdue':
            return overdue;
          case 'Unassigned':
            return !assigned;
          case 'Exceptions':
            return ['grant', 'exception', 'expired'].includes(status);
          case 'Awaiting decision':
            return ['request', 'exception', 'evidence'].includes(status);
          case 'Closed by review':
            return status === 'close';
          default:
            return true;
        }
      });
      announce(quantity(pending.length, 'matching review'));
      panel.replaceChildren(h2('Review status · ' + pending.length));
      for (const f of pending.slice(0, end)) {
        const { assigned, status, overdue } = caseInfo(f);
        panel.append(
          btn(
            'finding',
            () => detail(f),
            el(
              'div',
              'identity',
              el('strong', '', f.advisory),
              text(f.application + ' · ' + f.component),
              assigned
                ? text(
                    assigned.owner +
                      ' · ' +
                      (overdue ? 'Overdue ' : 'Due ') +
                      assigned.due +
                      ' UTC',
                  )
                : null,
            ),
            badge(
              f.conflicting_proposals ? 'Resolve conflict' : status ? labels[status] : 'Proposed',
              f.conflicting_proposals || overdue || status === 'expired' ? 'gap' : '',
            ),
            icon('chevron'),
          ),
        );
      }
      if (pending.length > end) panel.append(link('Show more', () => draw(end + 50)));
      if (!pending.length) panel.append(text('No proposals to review.'));
    }
    draw(50);
    main.append(panel);
    checks(main, false, true);
  }
  function coverage(kind) {
    page(
      'Workload coverage',
      'Reported engine status by application. Incomplete coverage leaves risk unknown.',
    );
    const kinds = [...new Set(runs.map((r) => r.kind))].sort();
    const app = select('All applications', apps, () => draw()),
      type = select('All workload types', kinds, () => draw());
    if (typeof kind === 'string') type.value = kind;
    if (kind?.app) app.value = kind.app;
    const gap = el('input');
    gap.type = 'checkbox';
    gap.checked = Boolean(kind?.gaps) && runs.some(needsReview);
    gap.onchange = () => draw();
    const box = el('section', 'box');
    const summary = el('div', 'stack');
    function draw(n = 50) {
      const selected = runs.filter(
        (r) =>
          (!app.value || app.value === r.application) && (!type.value || type.value === r.kind),
      );
      const visible = selected.filter((r) => !gap.checked || needsReview(r));
      const incomplete = selected.filter((r) => r.status !== 'complete').length;
      const assets = new Set(selected.map((r) => r.asset));
      const affected = list.filter((f) => assets.has(f.asset));
      summary.replaceChildren();
      if (type.value) {
        const topics = /^(kubernetes|k8s)(_|$)/.test(type.value)
          ? 'Check namespace scope, RBAC review and network policy evidence.'
          : /(^|_)vm($|_)|^virtual_machine$/.test(type.value)
            ? 'Confirm OS inventory, patch level and snapshot date.'
            : /^ai(_|$)/.test(type.value)
              ? 'Confirm model provenance, artifact review and accelerator inventory.'
              : 'Check image identity and engine coverage.';
        summary.append(
          note(
            quantity(assets.size, 'workload') +
              ' · ' +
              quantity(affected.length, 'finding') +
              ' · ' +
              quantity(incomplete, 'incomplete run'),
            topics + ' These checks require separate evidence.',
          ),
        );
      }
      announce(quantity(visible.length, 'matching engine run'));
      box.replaceChildren(h2(quantity(visible.length, 'engine run')));
      for (const r of visible.slice(0, n)) {
        const d = el(
          'details',
          '',
          el(
            'summary',
            '',
            r.application + ' · ' + r.kind + ' · ' + r.engine,
            ' ',
            state(r.status),
            validity(r) ? badge(validity(r), 'gap') : null,
          ),
          kv('Workload', r.asset),
          kv('Observations', r.observations),
          kv('Engine version', r.version || 'Unknown'),
          kv('Feed revision', r.feed || 'Unknown'),
        );
        if (s.Evaluation) {
          const asset = s.Sample.assets.find(a => a.id === r.asset);
          const host = asset.posture?.host;
          const ai = asset.posture?.ai;
          const cluster = asset.posture?.kubernetes;
          if (host) d.append(kv('Platform', host.platform.replaceAll('_', ' ')),
            kv('Operating system', host.release), kv('Patch status', host.patch_status));
          if (ai) d.append(kv('Accelerator', ai.gpu), kv('CUDA', ai.cuda), kv('Driver', ai.driver));
          if (cluster) d.append(kv('Cluster', cluster.cluster), kv('Namespace', cluster.namespace));
          d.append(link('Review associated findings', () => go('risks', {asset: r.asset})));
          const original = asset.runs.find(run => run.engine === r.engine);
          if (original) d.append(el('details', '', el('summary', '', 'Original sample record'),
            el('pre', 'sample-source', JSON.stringify(original, null, 2))));
        }
        imageEvidence(d, r);
        if (r.source_sha256) d.append(kv('Source SHA-256', r.source_sha256));
        if (s.Role === 'custodian' && s.Originals && r.source_sha256)
          d.append(download('/source/' + r.source_sha256, 'Download original JSON'));
        box.append(d);
      }
      if (visible.length > n) box.append(link('Show more', () => draw(n + 50)));
    }
    main.append(
      el('div', 'filters', app, type, el('label', '', gap, imageRuns.length ? ' Incomplete or expired' : ' Incomplete only')),
      summary,
      box,
    );
    draw();
  }
  function tour(i) {
    const steps = [
      ['Welcome to Krino', 'Start with the business impact, then follow a finding to the original observation. Everything here is synthetic.', 'home'],
      ['Assess a workload', 'Run a native check of the local worker, evaluate entered workload settings or import evidence. Each result shows its origin.', 'scan'],
      ['Read consensus', 'Krino groups observations by workload, advisory and installed component. Four matches can describe one finding. Shared feeds limit independence.', 'risks'],
      ['Prioritize risk', 'Open a high-priority finding to see how exposure, execution and business impact affect urgency.', 'risks'],
      ['Plan a fix', 'Compare proposed changes across applications. Practice reviewing a shared dependency update without changing any system.', 'verify'],
      ['Inspect evidence', 'Expand a workload for engine status and feed details. Each finding links back to the original sample.', 'inventory'],
      ['Share a report', 'Print a PDF or download the full assessment. View filters do not restrict the exported scope.', 'reports'],
      ['Connect infrastructure', 'Review prerequisites with an administrator before enabling any integration outside the sandbox.', 'integrations'],
    ];
    const [title, copy, destination] = steps[i];
    panel(title, el('div', 'stack', badge('Step ' + (i + 1) + ' of ' + steps.length), text(copy),
      link('Open this workspace', () => go(destination)),
      row(btn('link', () => dialog.close(), 'Skip tour'),
        i ? btn('link', () => tour(i - 1), 'Previous') : null,
        btn('primary', () => i === steps.length - 1 ? dialog.close() : tour(i + 1),
          i === steps.length - 1 ? 'Finish' : 'Next'))));
  }
  const engines = [
    ['Krino native CVE matching', 'Authorized inventory and verified advisory feeds'],
    ['Trivy', 'Pinned worker and a fresh, verified vulnerability database'],
    ['Grype', 'Pinned worker and a compatible verified database snapshot'],
    ['Clair image scans', 'Requires an updated matcher and an authorized image worker. See Integrations for Clair and Quay service checks.'],
  ];
  function connections(items) {
    const box = el('section', 'box stack', h2('Live connections'));
    for (const [name, need] of items) box.append(kv(name + ' · Unavailable', need));
    return box;
  }
  function integrations() {
    location.assign('/local/#integrations');
  }
  let stage = 0;
  function rehearsal() {
    const steps = [
      ['Request testing', 'Catalog and Checkout share catalog 1.0. The proposed change upgrades both to 1.2.'],
      ['Approve sample test', 'The application owner requested testing. Review the shared change and rollback plan.'],
      ['Inspect verification', 'A second reviewer approved an isolated test. No deployment was authorized.'],
      ['Rehearse rollback', 'Sample test record QA-17 shows catalog 1.2 and passing checkout checks. Production closure still requires independent evidence.'],
      ['Restart simulation', 'Rollback record QA-18 restored catalog 1.0. The original risk is open again.'],
    ];
    const box = el('section', 'box stack');
    function draw() {
      const [action, description] = steps[stage];
      box.replaceChildren(h2('Simulated change · Catalog and Checkout'),
        text('Practice only. No external changes or approvals are recorded. Reload to reset.'),
        ...steps.slice(0, stage + 1).map(([, message], i) => kv('Step ' + (i + 1), message)),
        btn('primary', () => { stage = (stage + 1) % steps.length; draw(); box.querySelector('button').focus(); }, action));
      announce(description);
    }
    draw();
    return box;
  }
  function scan() {
    page(
      'Scan a workload',
      s.Local || s.Evaluation ? 'Start a local assessment or bring your own evidence. Live vulnerability engines remain disconnected.' : 'Live scanning is unavailable in an offline report. Review saved evidence or prepare a local import.',
    );
    if (s.Local || s.Evaluation) main.append(el('section', 'box stack',
      h2('Krino native · Available'), text('Measure the running worker or evaluate Kubernetes and OpenShift settings. These checks cover posture only.'),
      row(localLink('Run native assessment', '#native'), localLink('Import evidence','#import'), localLink('Assessment history', '#history'), localLink('System health', '#health'))));
    main.append(link('Review best practices',()=>go('practices')));
    if (s.Local) main.append(connections(engines));
    if (s.Evaluation) main.append(connections(engines), link('Explore sample results', () => go('risks')));
    main.append(
      el(
        'section',
        'box stack',
        h2('1. Choose saved results'),
        text(
          'Combine separate scanner files with a digest-bound SBOM or use a private krino.results/v1 file.',
        ),
        h2('2. Import with the local CLI'),
        el(
          'code',
          '',
          'krino import-results --input results.json --output snapshot.json --require-complete',
        ),
        text('Inspect incomplete runs before making a release decision. Never upload credentials.'),
        h2('3. Check this assessment'),
        link('Review workload coverage', () => go('inventory')),
      ),
    );
  }
  const categoryNames = {vulnerability:'Vulnerabilities',hardening:'Security configuration',industry:'Industry practices',
    vendor:'Vendor guidance', operations:'Operational readiness',performance:'Resource management',
    resilience:'Availability and resilience',recovery:'Backup and recovery',lifecycle:'Lifecycle and support',compliance:'Compliance'};
  const practices = p.practices || {};
  const results = practices.results || [];
  const totals = practices.totals || {};
  function practiceSummary(target, print = false) {
    if (!practices.version) return;
    const box = el('section', 'box stack practice-summary',
      row(h2('Configuration and best practices'), print ? null : link('Review best practices', () => go('practices'))),
      text((practices.profile?.map(k=>categoryNames[k]).join(' · ') || 'All applicable categories') + ' · ' + practices.version));
    if (results.length) {
      const counts = el('div','practice-counts');
      for (const [status,n] of Object.entries(totals))
        counts.append(el('span','',el('b','',String(n)), ' ' + status.replaceAll('_',' ')));
      box.append(counts);
    }
    if (practices.uncovered?.length) box.append(text('No applicable pack for ' + practices.uncovered.join(', ')));
    if (practices.approval) {
      const a = practices.approval;
      box.append(text('Approved pack ' + a.revision + ' · ' + a.reviewer + ' · ' + a.license_ref + ' · valid until ' + a.expires_at),
        text('Pack SHA-256 ' + a.pack_sha256 + ' · signer ' + a.key_sha256));
    }
    target.append(box);
  }
  // Authoring stays local. Only the report verifier can admit signed bytes.
  function policyDraft(item, exception) {
    const rule=item.rule;
    const fields=[];
    function field(label,initial='',max=128) {
      const input=el('input');
      input.type='text';
      input.maxLength=max;
      input.value=initial;
      fields.push(el('label','draft-field',label,input));
      return input;
    }
    const reviewer=field('Review owner');
    const license=field('Content permission reference');
    const revision=field('Pack revision');
    const expires=field('Expires on (UTC)');
    expires.type='date';
    const name=field(exception?'Compensating control':'Organizational rule ID',exception?'':'org.',exception?256:63);
    const detail=field(exception?'Evidence SHA-256':'Corrective action',exception?'':rule.action,exception?64:256);
    const error=text('');
    error.setAttribute('role','alert');
    function save() {
      const end=Date.parse(expires.value);
      const now=new Date();
      if (![reviewer,license,revision,name,detail].every(v=>v.value.trim() && v.value===v.value.trim()) ||
          !(end>now.getTime()) || (exception ? !/^[0-9a-f]{64}$/.test(detail.value) : !/^org\.[a-z0-9._-]+$/.test(name.value))) {
        error.textContent='Complete all fields, use a future expiry and check the '+(exception?'lowercase evidence digest.':'org. identifier.');
        return;
      }
      const draft={schema:'krino.practice-pack/v1',reviewer:reviewer.value,license_ref:license.value,
        revision:revision.value,catalog_sha256:practices.catalog_sha256,valid_from:now.toISOString(),
        expires_at:new Date(end).toISOString(),rules:[],exceptions:[]};
      if (exception) {
        draft.snapshot_sha256=p.snapshot_sha256;
        draft.exceptions.push({asset:item.asset,rule_id:rule.id,revision:rule.revision,
          compensating_control:name.value,evidence_sha256:detail.value});
      } else draft.rules.push({...rule,id:name.value,revision:revision.value,action:detail.value});
      const url=URL.createObjectURL(new Blob([JSON.stringify(draft,null,2)+'\n'],{type:'application/json'}));
      const a=download(url,'Unsigned draft');
      a.download='krino-unsigned-draft.json';
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      dialog.close();
    }
    panel(exception?'Request an exception':'Draft an organizational rule',
      text(item.asset+' · '+rule.id+' · '+rule.title),
      text('Unsigned local file only. Review scope, rights and all fields offline. An authorized reviewer must sign the final bytes. Verify with krino report before use.'),
      ...fields,error,btn('primary',save,'Download unsigned draft'));
  }
  function catalogReview() {
    const due=Date.parse(practices.review_due);
    const approval=practices.approval;
    const current=Date.now();
    const checks=results.filter(r=>!['not_applicable','not_assessed'].includes(r.status));
    const complete=checks.filter(r=>['pass','fail','warning','approved_exception'].includes(r.status)&&!r.conflict);
    const box=el('section','box stack practice-catalog',
      row(h2('Rule coverage'),badge(practices.version)),
      text(complete.length+' of '+checks.length+' in-scope checks have a decision · '+(checks.length-complete.length)+' need evidence or review.'),
      text('Profile · '+(practices.technology||'All technologies')+' · '+(practices.profile?.map(k=>categoryNames[k]).join(', ')||'All categories')));
    if(practices.archived || current>=due) box.append(note('Catalog review required','Historical or overdue rules. Compare with the current approved catalog before acting.'));
    if(approval && Date.parse(approval.expires_at)<=current) box.append(note('Pack expired','Exception decisions are historical. Reassess with current approvals.'));
    const more=el('details','',el('summary','','Sources, signed rules and exceptions'),
      text('Built-in review due '+practices.review_due+' · SHA-256 '+practices.catalog_sha256),
      text('Expand a check to inspect its source or draft an organizational rule. Request an exception on a nonconflicting failure or warning. Approval and key management stay offline.'));
    const byTech=new Map();
    for(const r of results){
      if(!byTech.has(r.technology)) byTech.set(r.technology,new Set());
      byTech.get(r.technology).add(r.rule.id);
    }
    for(const [kind,ids] of byTech) more.append(kv(kind,quantity(ids.size,'distinct rule')));
    if(approval) more.append(text('Signed by '+approval.reviewer+' · '+approval.revision+' · expires '+approval.expires_at),
      text('Pack SHA-256 '+approval.pack_sha256+' · signer '+approval.key_sha256));
    box.append(more);
    main.append(box);
  }
  function practiceDetail(r, print = false) {
    const rule = r.rule;
    const title = el(print ? 'h3' : 'summary','', rule.title + ' ',
      badge(r.status.replaceAll('_',' '), r.status === 'pass' ? 'ok' : r.status === 'not_applicable' ? '' : 'gap'),
      badge(r.priority,r.priority),
      el('span','practice-id',r.application + ' · ' + r.asset + ' · ' + categoryNames[rule.category]));
    const box = el(print ? 'section' : 'details','practice-detail',title);
    function populate() {
      if (box.children.length > 1) return;
      box.append(text(rule.id + ' · rev ' + rule.revision + ' · ' + r.technology + ' ' + (r.version || '') + ' · ' + (rule.requirement === 'unsupported' ? 'support boundary' : rule.requirement)),
        kv('Evidence', rule.evidence + ' = ' + r.observed + ' · expected ' + rule.expect.replaceAll('_',' ')),
        kv('Origin', (s.Evaluation?'Synthetic example · ':'') + r.evidence_class+' · '+r.origin), kv('Scope',r.context),kv('Owner',r.owner),
        kv('Risk',rule.severity + ' severity · ' + rule.confidence + ' confidence'),
        kv('Assessment',r.reason), kv('Consequences',rule.consequence));
      if (r.verification_sha256) box.append(kv('Signed verification evidence',r.verification_sha256));
      if (r.exception) box.append(kv('Approved exception',r.exception));
      if (r.conflict) box.append(note('Guidance conflict','Resolve competing policies with both owners before planning a change.'));
      box.append(kv('Recommendation',rule.action),kv('Change impact',rule.impact),kv('Verify',rule.verify),
        kv('Exception conditions',rule.exception),kv('Source',rule.source.publisher + ' · ' + rule.source.reference),
        kv('Source revision',rule.source.revision),kv('Related control',rule.mapping));
      if (!print && rule.id.startsWith('KR-') && rule.source.reference.startsWith('https://')) {
        const doc=el('a','link','Open source documentation ↗');
        doc.href=rule.source.reference;
        doc.target='_blank';
        doc.rel='noreferrer noopener';
        box.append(doc);
      }
      if (!print && !rule.id.startsWith('control/')) {
        const actions=el('div','draft-actions');
        if (['true','false'].includes(rule.expect)) actions.append(link('Draft organizational rule',()=>policyDraft(r,false)));
        if (['fail','warning'].includes(r.status)&&!r.conflict) actions.append(link('Request exception',()=>policyDraft(r,true)));
        if (actions.childElementCount) box.append(actions);
      }
    }
    if (print) populate();
    else box.ontoggle = populate;
    return box;
  }
  function practicePlan(target,print=false) {
    const items=practices.actions || [];
    if (!items.length) return;
    const box=el('section','box stack',h2('Corrective actions across workloads'),
      text('Estimates across the assessment. Confirm dependencies and obtain approval before making changes.'));
    for (const item of items) {
      box.append(el(print?'div':'details','',el(print?'strong':'summary','',item.priority + ' · ' + item.action + '  ·  ' + quantity(item.assets.length,'workload')),
        text(item.applications.join(' · ')),text('Workloads · ' + item.assets.join(', ')),text('Rules · ' + item.rules.join(', '))));
    }
    target.append(box);
  }
  function practiceDrift(target,print=false) {
    const changes=p.comparison?.practice_changes;
    if (!changes?.length) return;
    const box=el(print?'section':'details','box',el(print?'h2':'summary','',quantity(changes.length,'practice change')),
      text('An observed pass records evidence at capture. It cannot independently close a remediation.'));
    for (const d of changes) box.append(kv(d.application+' · '+d.asset+' · '+d.rule_id,
      d.change.replaceAll('_',' ')+' · '+d.before+' → '+d.after));
    target.append(box);
  }
  function practiceReview(focus) {
    page('Best practices and vulnerabilities','Compare evidence and recommendations. A pass applies only to the recorded setting. Control mappings do not establish compliance.');
    const box=el('section','box stack');
    const data=results.filter(r=>!focus||group(r)===focus).map(r=>({item:r,technology:r.technology,application:r.application,asset:r.asset,source:r.rule.source.publisher,
      category:categoryNames[r.rule.category],severity:r.rule.severity,status:r.status.replaceAll('_',' '),owner:r.owner,priority:r.priority}));
    if(focus) main.append(el('div','onboard',badge(scopes.find(v=>v[0]===focus)[2]),link('Show all categories',()=>go('practices'))));
    if(!focus) for (const f of list) data.push({finding:f,technology:f.kind,application:f.application,asset:f.asset,source:f.engines,
      category:categoryNames.vulnerability,severity:(f.Severity||'unknown').toLowerCase(),
      status:f.signed_decision?.verdict || 'reported',owner:caseInfo(f).assigned?.owner || 'Unassigned',priority:f.Level});
    const order=['Urgent','High','Review','Verify','Routine','Monitor','Observe','Reviewed'];
    data.sort((a,b)=>order.indexOf(a.priority)-order.indexOf(b.priority));
    const filters=el('div','practice-filters');
    const inputs={};
    for (const [key,title] of Object.entries({category:'Category',status:'Status',technology:'Technology',application:'Application',
      asset:'Workload',source:'Rule or scanner source',severity:'Severity',owner:'Remediation owner'})) {
      const options=[...new Set(data.flatMap(d=>d[key]))].sort();
      inputs[key]=select(title,options,()=>draw());
      filters.append(inputs[key]);
    }
    const summary=el('div','row');
    const rows=el('div','');
    const reset=btn('link',()=>{for (const v of Object.values(inputs)) v.value='';draw();},'Clear filters');
    function draw(limit=30) {
      const matches=data.filter(d=>Object.entries(inputs).every(([k,v])=>!v.value || [d[k]].flat().includes(v.value)));
      const title=quantity(matches.length,'matching record');
      summary.replaceChildren(h2(title),reset);
      announce(title);
      rows.replaceChildren(...matches.slice(0,limit).map(d=>d.item?practiceDetail(d.item):findingRow(d.finding)));
      if (matches.length>limit) rows.append(link('Show more results',()=>draw(limit+30)));
    }
    const stats=el('section','stats');
    for(const [label,n,field,value] of [['Vulnerability instances',list.length,'category','Vulnerabilities'],['Failed checks',totals.fail,'status','fail'],
        ['Warnings',totals.warning,'status','warning'],['Insufficient evidence',totals.insufficient_evidence,'status','insufficient evidence']]){
      const b=btn('stat',()=>{for(const v of Object.values(inputs)) v.value='';inputs[field].value=value;draw();},el('span','',label),el('b','',String(n||0)));
      b.disabled=!n;
      stats.append(b);
    }
    if(!focus) main.append(stats);
    if(practices.version) catalogReview();
    practiceDrift(main);
    box.append(summary,filters,rows);
    main.append(box);
    draw();
    if(!focus) practicePlan(main);
  }
  function checks(target, print = false, review = false) {
    const items = p.workload_checks || [];
    if (!items.length) return;
    const box = el('section', 'box stack', h2('Workload and control evidence'),
      text('Supplied evidence at capture. Manual decisions and exceptions do not establish compliance. Review flagged results with workload owners.'));
    const rows = el('div', '');
    const needsReview = (c) => !['reported', 'automated_pass'].includes(c.status);
    const byAsset = new Set(list.map((f) => f.asset));
    const app = select('Evidence application', [...new Set(items.map(c => c.application))].sort(), () => draw());
    const type = select('Evidence type', [...new Set(items.map(c => c.kind))].sort(), () => draw());
    const pending = el('input', '');
    pending.type = 'checkbox';
    pending.checked = review;
    pending.onchange = () => draw();
    if (!print) box.append(el('div', 'filters', app, type, el('label', '', pending, ' Needs review')));
    function draw(limit = 50) {
      const selected = items.filter(c => (!app.value || c.application === app.value) &&
        (!type.value || type.value === c.kind) && (!pending.checked || needsReview(c)));
      const title = quantity(selected.length, 'evidence record');
      rows.replaceChildren(el('strong', '', title));
      if (!print) announce(title);
      for (const c of selected.slice(0, print ? selected.length : limit)) {
        const d = el(print ? 'section' : 'details', '',
          el(print ? 'h3' : 'summary', '', c.application + ' · ' + c.asset + ' · ' + c.topic + ' ',
            badge(c.status.replaceAll('_', ' '), needsReview(c) ? 'gap' : '')),
          text(c.detail), text(c.recommendation));
        if (!print && byAsset.has(c.asset)) d.append(link('Review associated findings', () => go('risks', {asset:c.asset})));
        rows.append(d);
      }
      if (!print && selected.length > limit) rows.append(link('Show more evidence', () => draw(limit + 50)));
    }
    draw();
    box.append(rows);
    target.append(box);
  }
  function compliance() {
    page(
      'Assessment readiness',
      'These checks describe the evidence in this assessment. Formal compliance evaluation is unavailable.',
    );
    const box = el('section', 'box stack');
    for (const [label, value] of [
      [
        'Expected engine runs',
        total.incomplete_runs ? total.incomplete_runs + ' incomplete' : 'Complete as declared',
      ],
      [
        'Signed inventory policy',
        p.snapshot_authentication
          ? p.snapshot_authentication.policy_incomplete_runs
            ? 'Coverage gaps'
            : 'Verified at export'
          : 'Unavailable',
      ],
      [
        'Source fingerprints',
        runs.filter((r) => r.source_sha256).length + ' of ' + runs.length + ' runs',
      ],
      ['Disagreements', p.overlap.instances_with_disagreements],
      ['CIS · DISA STIG · OpenSCAP', s.Local ? 'Supplied evidence only' : 'Not assessed'],
    ])
      box.append(kv(label, value));
    box.append(link('Inspect run status', () => go('inventory')));
    main.append(box, readiness(),link("Review best practices",()=>go("practices")));
    if (s.Evaluation) main.append(el('section', 'box stack', h2('Draft POA&M · Billing'),
      kv('DEMO-CIS-1 · Platform team', 'Restrict network access by 15 January 2027'),
      kv('DEMO-AC · Assurance team', 'Review permissions by 1 February 2027'),
      download('/poam.json', 'Download synthetic OSCAL POA&M')));
    checks(main);
  }
  function tools() {
    page('All tools', 'Choose a task or inspect a workload group in this assessment.');
    main.append(link('Assessment results',()=>go('results')));
    if(local) main.append(el('details','box',el('summary','','Administration and settings'),
      row(localLink('System health','#health'),localLink('Native checks','#native'),localLink('Advanced import','#import')),
      text('Use the theme switch in the header. Credentials and reviewer enrollment stay in the local quickstart.')));
    main.append(el('div', 'cards', ...Tasks.filter(t => t.ID !== 'tools').map(task)));
    const box = el('section', 'box stack', h2('Workload groups'));
    if (p.workload_checks?.length) box.append(link('Workload and control evidence', () => go('compliance')));
    for (const [name, re] of [
      ['Kubernetes', /^(kubernetes|k8s|openshift|running_container)(_|$)/],
      ['Hosts', /^(host|physical|node|linux_host|windows_host)$/],
      ['Virtual machines', /(^|_)vm($|_)|^virtual_machine$/],
      ['AI workloads', /^ai(_|$)/],
      ['Containers', /^container(_|$)/],
    ]) {
      const kinds = [...new Set(runs.filter((r) => re.test(r.kind)).map((r) => r.kind))];
      if (!kinds.length) box.append(kv(name, 'No supplied evidence'));
      for (const k of kinds) box.append(link(name + ' · ' + k, () => go('inventory', k)));
    }
    main.append(box);
  }
  document.addEventListener('keydown', (e) => {
    if (
      e.key === '/' &&
      !dialog.open &&
      !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)
    ) {
      e.preventDefault();
      searchTasks();
    }
  });
  window.addEventListener('beforeprint', () => {
    const paper = $('#paper');
    if (countsForPrint) {
      paper.replaceChildren(el('h1','','Krino · Filtered counts'), ...countsForPrint,
        text('Run counts cover the application scope. Counts describe reported evidence only. A review decision does not prove remediation.'));
      return;
    }
    paper.replaceChildren(
      el('h1', '', s.Evaluation ? 'Krino · Synthetic assessment' : s.Local ? 'Krino · Local evidence' : 'Krino assessment'),
      text(stamp + ' · ' + (p.scope || 'All supplied applications')),
      text('Snapshot SHA-256 ' + p.snapshot_sha256),
      text(
        p.snapshot_authentication
          ? 'Verified at export · ' +
              p.snapshot_authentication.policy_incomplete_runs +
              ' policy gaps'
          : 'Unsigned snapshot',
      ),
      h2('Executive summary'),
      text(
        total.assets +
          ' workloads · ' +
          observed(list.length,'finding',coverageGap()) + ' · ' +
          (coverageGap()&&!high.length?'priority count unknown':high.length+' high or urgent'+(coverageGap()?' observed':'')) + ' · ' +
          total.incomplete_runs +
          ' incomplete runs · ' +
          quantity(p.overlap.instances_with_disagreements, 'disagreement'),
      ),
      text(p.counting),
      h2('Engine coverage'),
    );
    for (const r of runs)
      paper.append(
        el(
          'p',
          '',
          r.application +
            ' · ' +
            r.kind +
            ' · ' +
            r.engine +
            ' · ' +
            r.status +
            ' · ' +
            r.asset +
            ' · ' +
            (r.feed || 'Feed unknown') +
            (r.image ? ' · ' + (validity(r) || 'Within recorded dates at print') +
              ' · Database expires ' + r.image.database_expires_at : '') +
            ' ' +
            (r.source_sha256 || ''),
        ),
      );
    practiceSummary(paper,true);
    practicePlan(paper,true);
    practiceDrift(paper,true);
    for(const r of results) paper.append(practiceDetail(r,true));
    changePlan(paper, true);
    checks(paper, true);
    if (list.length) paper.append(el('h2', 'newpage', 'Findings and evidence'));
    for (const f of list) {
      const group = el(
        'section',
        'printFinding',
        el('h3', '', f.Level + ' · ' + f.application + ' · ' + f.advisory),
        text(f.asset + ' · ' + f.component + ' ' + f.installed),
        text(f.Reasons.join(' ')),
      );
      if (f.overlap.shared_lineages)
        group.append(text('Shared intelligence · ' + f.overlap.shared_lineages.join(', ')));
      for (const e of f.evidence)
        group.append(
          el(
            'p',
            '',
            [
              e.engine,
              e.source_advisory,
              e.run_status,
              e.disposition,
              e.severity,
              e.proposal,
              e.impact,
              e.priority,
              e.rationale,
            ]
              .filter(Boolean)
              .join(' · '),
          ),
        );
      paper.append(group);
    }
  });
  window.addEventListener('afterprint', () => {countsForPrint=undefined; $('#paper').replaceChildren();});
  const taskRoute = s.Local && /^#task-(0|[1-9][0-9]{0,5})$/.exec(location.hash);
  const selected = taskRoute && list.find(f=>f.id===Number(taskRoute[1]));
  go(s.Lab||selected?'verify':s.Local?'results':'home');
  if(selected)detail(selected);
})();
