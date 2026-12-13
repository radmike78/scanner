'use strict';
(() => {
  const $ = (selector) => document.querySelector(selector);
  const {
    Portfolio: p,
    Tasks,
    Priority,
    Subjects,
    Session: s,
  } = JSON.parse($('#data').content.textContent);
  $('#data').remove();
  const main = $('main'),
    dialog = $('dialog'),
    total = p.totals;
  const list = (p.instances || []).map((f, id) => ({
    ...f,
    id,
    engines: f.reporting_engines,
    ...Priority[id],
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
    if (s.Role)
      buttons.append(
        download('/assessment.xlsx', 'Excel workbook'),
        download('/assessment.csv', 'CSV evidence'),
        download('/assessment.json', 'JSON portfolio'),
      );
    else
      buttons.append(
        text('For an Excel workbook, export this saved assessment with the Krino CLI.'),
        el('code', '', 'krino report --snapshot FILE --format xlsx > assessment.xlsx'),
      );
    panel(
      'Export assessment',
      text(
        'Includes all applications in this report, regardless of view filters. Keep exported files private.',
      ),
      buttons,
    );
  }
  const nav = { home: 'Overview', risks: 'Findings', verify: 'Remediation', tools: 'All tools' };
  function menu(active) {
    const tabs = el('nav');
    tabs.setAttribute('aria-label', 'Main navigation');
    for (const [id, label] of Object.entries(nav)) {
      const b = btn('', () => go(id), label);
      if (id === active) b.setAttribute('aria-current', 'page');
      tabs.append(b);
    }
    const logo = btn('brand', () => go('home'), el('span', 'mark', 'K'), 'Krino');
    const mode = s.Role ? s.Tenant + ' · ' + s.Role : 'Offline report';
    $('header').replaceChildren(
      el(
        'div',
        'bar',
        logo,
        tabs,
        el(
          'div',
          'right',
          el('span', 'mode', icon('lock'), mode),
          btn('primary', exports, icon('reports'), 'Export'),
        ),
      ),
    );
    $('footer').replaceChildren(
      el(
        'span',
        '',
        p.snapshot_authentication ? 'Signature verified at export' : 'Unsigned snapshot',
      ),
      el('code', '', 'SHA-256  ' + p.snapshot_sha256),
    );
  }
  function go(id, option) {
    if (dialog.open) dialog.close();
    if (id === 'reports') {
      exports();
      return;
    }
    menu(id);
    main.replaceChildren();
    if (s.Role)
      main.append(el('div', 'context', icon('lock'), s.Tenant + ' · ' + s.Actor + ' · ' + s.Role));
    if (id !== 'home') main.append(btn('back', () => go('home'), icon('back'), 'Overview'));
    if (p.snapshot_authentication?.policy_incomplete_runs)
      main.append(
        note(
          'Policy coverage incomplete',
          p.snapshot_authentication.policy_incomplete_runs +
            ' incomplete runs across the full policy, including outside this view.',
        ),
      );
    ({ home, risks: findings, verify: remediation, inventory: coverage, scan, tools, compliance })[
      id
    ](option);
    window.scrollTo(0, 0);
    if (document.activeElement !== document.body) main.focus({ preventScroll: true });
  }
  const subtitles = {
    scan: 'Review workload coverage',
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
      row(el('span', 'glyph ' + t.ID, icon(t.ID)), icon('arrow')),
      el('strong', '', t.Label),
      el('span', 'muted', subtitles[t.ID]),
    );
  }
  function home() {
    const q = input('Search tasks, e.g. “Show my risks”');
    const cards = el('div', 'cards', ...Tasks.slice(0, 4).map(task));
    const info = el('span', 'sr');
    info.setAttribute('role', 'status');
    const search = el('div', 'search', icon('search'), q, el('kbd', '', '/'), info);
    const found = () => {
      const words = (q.value.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter(
        (w) =>
          !'i want to the a an my can you please how do for on me show is are with this our'
            .split(' ')
            .includes(w),
      );
      if (!words.length) return Tasks.slice(0, 4);
      return Tasks.filter((t) =>
        words.every((w) =>
          (t.Label + ' ' + t.Keywords + ' ' + subtitles[t.ID])
            .toLowerCase()
            .includes(w.replace(/(container|image|vm)s$/, '$1').replace(/^fixes$/, 'fix')),
        ),
      );
    };
    q.oninput = () => {
      const matches = found();
      cards.replaceChildren(...matches.map(task));
      info.textContent = matches.length + ' tasks found';
      if (!matches.length) cards.append(link('No matches. Browse all tools', () => go('tools')));
    };
    q.onkeydown = (e) => {
      if (e.key === 'Enter' && found().length === 1) go(found()[0].ID);
      if (e.key === 'Escape') {
        q.value = '';
        q.oninput();
      }
    };
    main.append(el('div', 'hero', el('h1', '', 'What are you looking to do?'), search), cards);
    const heading = el(
      'div',
      'heading',
      h2('Assessment overview'),
      el('span', 'date', icon('clock'), stamp),
    );
    main.append(heading);
    const stats = el('section', 'stats');
    for (const [title, value, caption, action, tone] of [
      [
        'Workloads',
        total.assets,
        apps.length + ' application' + (apps.length === 1 ? '' : 's'),
        () => go('inventory'),
        '',
      ],
      [
        'Findings',
        list.length,
        total.distinct_advisories === 1
          ? '1 distinct advisory'
          : total.distinct_advisories + ' distinct advisories',
        () => go('risks'),
        '',
      ],
      ['High priority', high.length, 'High or urgent review', () => go('risks', 'priority'), 'hot'],
      [
        'Disagreements',
        p.overlap.instances_with_disagreements,
        'Conflicting source claims',
        () => go('risks', 'dispute'),
        'warn',
      ],
    ])
      stats.append(
        btn('stat', action, el('span', '', title), el('b', tone, value), el('small', '', caption)),
      );
    main.append(stats);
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
      queue.append(text('No findings reported. Check run status before drawing conclusions.'));
    const cover = el(
      'section',
      'box',
      row(
        h2('Engine coverage'),
        badge(
          total.incomplete_runs ? total.incomplete_runs + ' incomplete' : 'All reported',
          total.incomplete_runs ? 'gap' : 'ok',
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
    main.append(el('div', 'split', queue, cover));
  }
  function findingRow(f) {
    return btn(
      'finding',
      () => detail(f),
      el(
        'div',
        'identity',
        el('strong', '', f.advisory),
        el('span', 'muted', f.application + ' · ' + f.component + ' ' + f.installed),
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
    const search = input('Search findings or components');
    const app = select('All applications', apps, draw);
    const filter = select(
      'All priorities',
      ['High and urgent', 'Disagreements', 'Single source', ...order],
      draw,
    );
    if (mode === 'priority') filter.value = 'High and urgent';
    if (mode === 'dispute') filter.value = 'Disagreements';
    const items = el('section', 'box'),
      more = el('div', 'more');
    function draw(limit = 50) {
      if (typeof limit !== 'number') limit = 50;
      const set = list.filter(
        (f) =>
          (!app.value || app.value === f.application) &&
          [
            f.advisory,
            f.component,
            f.asset,
            ...f.evidence.map((e) => e.source_advisory || ''),
          ].some((t) => t.toLowerCase().includes(search.value.toLowerCase())) &&
          (!filter.value ||
            f.Level === filter.value ||
            (filter.value === 'High and urgent' && ['Urgent', 'High'].includes(f.Level)) ||
            (filter.value === 'Disagreements' && f.overlap.disagreements?.length) ||
            (filter.value === 'Single source' && f.engines.length === 1)),
      );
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
          'Urgent means critical severity, an immediate source recommendation or EPSS of at least 50%. High means high severity or EPSS of at least 10%. Lower-severity claims with gaps, disputes or unknown severity need review. Signed false positives are listed as reviewed. Remaining claims are routine. This review order uses supplied claims and cannot establish actual exposure, reachability or business impact.',
        ),
      ),
    );
    draw();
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
    if (s.Role === 'custodian' && s.Originals && r.source_sha256)
      d.append(download('/source/' + r.source_sha256, 'Download original JSON'));
    return d;
  }
  function detail(f) {
    const body = el(
      'div',
      'stack',
      row(badge(f.Level, f.Level), el('strong', '', f.application)),
      text(f.Reasons.join(' ')),
      kv('Workload', f.asset),
      kv('Component', f.component + ' ' + f.installed),
      kv('Severity', f.Severity),
      kv('Reporting engines', f.engines.length + ' of ' + f.overlap.expected_engines),
    );
    if (f.overlap.shared_lineages)
      body.append(kv('Shared intelligence', f.overlap.shared_lineages.join(', ')));
    if (f.signed_decision) body.append(kv('Review reference', f.signed_decision.evidence_ref));
    body.append(h2('Scanner evidence'), ...f.evidence.map((e) => evidence(f, e)));
    if (f.conflicting_proposals)
      body.append(note('Conflicting fixes', 'Resolve the disagreement before proposing a change.'));
    if (f.proposal) body.append(h2('Proposed change'), text(f.proposal), workflow(f));
    panel(f.advisory, body);
  }
  const labels = {
    request: 'Awaiting review',
    approve: 'Approved for testing',
    reject: 'Changes requested',
  };
  function workflow(f) {
    const events = history.filter((e) => e.index === f.id);
    const box = el(
      'div',
      'stack',
      text('Review applies only to testing this proposal. No change is executed or verified.'),
    );
    for (const e of events)
      box.append(note(labels[e.action], e.actor + ' · ' + e.at + ' · ' + e.reason));
    const last = events.at(-1)?.action;
    const actions =
      s.Role === 'analyst' && (!last || last === 'reject')
        ? ['request']
        : s.Role === 'approver' && last === 'request'
          ? ['approve', 'reject']
          : [];
    if (!actions.length) return box;
    const reason = input('Reason for this decision');
    reason.type = 'text';
    reason.maxLength = 256;
    const message = el('span', 'warn');
    message.setAttribute('role', 'alert');
    const buttons = el('div', 'filters');
    for (const action of actions)
      buttons.append(
        btn(
          'primary',
          async () => {
            if (!reason.value.trim()) {
              message.textContent = 'Give a reason for the decision.';
              return;
            }
            for (const b of buttons.children) b.disabled = true;
            try {
              const res = await fetch('/decision', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Krino-Intent': 'review' },
                body: JSON.stringify({
                  index: f.id,
                  subject: Subjects[f.id],
                  action,
                  reason: reason.value.trim(),
                  revision: history.length,
                  digest: p.snapshot_sha256,
                }),
              });
              if (!res.ok) throw Error();
              history.push(await res.json());
              dialog.close();
              go('verify');
            } catch {
              message.textContent = 'Decision could not be confirmed. Reload before retrying.';
            }
          },
          { request: 'Request review', approve: 'Approve for testing', reject: 'Request changes' }[
            action
          ],
        ),
      );
    box.append(reason, buttons, message);
    return box;
  }
  function remediation() {
    page(
      'Remediation',
      'Review proposed changes and their history. Live verification is unavailable in this workspace.',
    );
    if (!s.Role)
      main.append(
        note(
          'Read-only export',
          'A certificate-authenticated session is required to request or approve testing.',
        ),
      );
    const proposals = p.proposals || [];
    const box = el('section', 'box stack', h2('Corrective actions'));
    for (const a of proposals.slice(0, 50))
      box.append(
        note(
          a.change,
          a.application +
            ' · ' +
            (a.advisories.length === 1
              ? '1 distinct advisory'
              : a.advisories.length + ' distinct advisories') +
            ' · ' +
            quantity(a.instances, 'affected instance'),
        ),
      );
    if (proposals.length > 50)
      box.append(
        text(
          'Showing 50 of ' +
            proposals.length +
            ' corrective actions. Use the full export for all groups.',
        ),
      );
    if (!proposals.length) box.append(text('No undisputed corrective actions supplied.'));
    main.append(box);
    const panel = el('section', 'box', h2('Review status'));
    const pending = list.filter((f) => f.proposal || f.conflicting_proposals);
    function draw(end) {
      panel.replaceChildren(h2('Review status'));
      for (const f of pending.slice(0, end)) {
        const last = history.findLast((e) => e.index === f.id);
        panel.append(
          btn(
            'finding',
            () => detail(f),
            el(
              'div',
              'identity',
              el('strong', '', f.advisory),
              text(f.application + ' · ' + f.component),
            ),
            badge(
              f.conflicting_proposals
                ? 'Resolve conflict'
                : last
                  ? labels[last.action]
                  : 'Proposed',
              f.conflicting_proposals ? 'gap' : '',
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
  }
  function coverage(kind) {
    page(
      'Workload coverage',
      'Reported engine status by application. Incomplete coverage leaves risk unknown.',
    );
    const kinds = [...new Set(runs.map((r) => r.kind))].sort();
    const app = select('All applications', apps, () => draw()),
      type = select('All workload types', kinds, () => draw());
    if (kind) type.value = kind;
    const gap = el('input');
    gap.type = 'checkbox';
    gap.onchange = () => draw();
    const box = el('section', 'box');
    const summary = el('div', 'stack');
    function draw(n = 50) {
      const selected = runs.filter(
        (r) =>
          (!app.value || app.value === r.application) && (!type.value || type.value === r.kind),
      );
      const visible = selected.filter((r) => !gap.checked || r.status !== 'complete');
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
          ),
          kv('Workload', r.asset),
          kv('Observations', r.observations),
          kv('Engine version', r.version || 'Unknown'),
          kv('Feed revision', r.feed || 'Unknown'),
        );
        if (r.source_sha256) d.append(kv('Source SHA-256', r.source_sha256));
        if (s.Role === 'custodian' && s.Originals && r.source_sha256)
          d.append(download('/source/' + r.source_sha256, 'Download original JSON'));
        box.append(d);
      }
      if (visible.length > n) box.append(link('Show more', () => draw(n + 50)));
    }
    main.append(
      el('div', 'filters', app, type, el('label', '', gap, ' Incomplete only')),
      summary,
      box,
    );
    draw();
  }
  function scan() {
    page(
      'Scan a workload',
      'Live scanning is unavailable here. Review the saved assessment or prepare another local import.',
    );
    main.append(
      el(
        'section',
        'box stack',
        h2('1. Choose saved results'),
        text(
          'Use a private krino.results/v1 file with a manifest digest and the available engine reports.',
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
      ['CIS · DISA STIG · OpenSCAP', 'Not assessed'],
    ])
      box.append(kv(label, value));
    box.append(link('Inspect run status', () => go('inventory')));
    main.append(box);
  }
  function tools() {
    page('All tools', 'Choose a task or inspect a workload group in this assessment.');
    main.append(el('div', 'cards', ...Tasks.map(task)));
    const box = el('section', 'box stack', h2('Workload groups'));
    for (const [name, re] of [
      ['Kubernetes', /^(kubernetes|k8s)(_|$)/],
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
      !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName) &&
      $('.search input')
    ) {
      e.preventDefault();
      $('.search input').focus();
    }
  });
  window.addEventListener('beforeprint', () => {
    const paper = $('#paper');
    paper.replaceChildren(
      el('h1', '', 'Krino assessment'),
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
          list.length +
          ' findings · ' +
          high.length +
          ' high or urgent · ' +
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
            ' ' +
            (r.source_sha256 || ''),
        ),
      );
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
  window.addEventListener('afterprint', () => $('#paper').replaceChildren());
  go('home');
})();
