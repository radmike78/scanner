'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const input = $('format');
  const notes = {
    results: 'Choose a krino.results/v1 JSON document with a digest, package inventory and embedded scanner reports. Try testdata/results.json for a synthetic example.',
    snapshot: 'Choose a krino.snapshot/v1 JSON document. Try testdata/coordination.json for a synthetic review exercise.',
    bundle: 'Choose a Krino bundle JSON with asset collection times. Coverage stays unknown or partial.',
    'dpkg-status': 'Use a copy of a Debian status file. Only summarized inventory and evidence fingerprints are retained.',
    'dpkg-query': 'Use installed package rows with tab-separated name:architecture, version, installed and ok fields.',
    'rpm-query': 'Use one tab-separated name:architecture and epoch:version-release per line.',
    'windows-dism': 'Use a supported Windows DISM JSON array of PackageName and PackageState fields. Pending operations prevent acceptance.',
    guest: 'Use a Krino guest JSON record with VMware, Nutanix or OpenShift Virtualization identity and installed packages.',
    pod: 'Choose one exported v1 Pod JSON with UID and creation time. Only the projected posture and evidence digest are stored.',
    openshift: 'Choose one exported OpenShift v1 Pod JSON with UID and creation time.',
    inference: 'Use an inference inventory JSON record with accelerator, model and service metadata. Never upload models.',
    xccdf: 'Use XCCDF 1.2 results XML and the exact target identifier.',
    oval: 'Use OVAL results XML and the exact target identifier.',
    ckl: 'Use a STIG checklist XML and the exact asset identifier.',
    oscal: 'Use OSCAL assessment results JSON and the subject UUID.',
    poam: 'Use an OSCAL POA&M JSON document and the subject UUID.',
  };
  const notice = message => { $('notice').textContent = message; };
  function pick() {
    const type = input.value;
    const contextual = !['results', 'snapshot', 'bundle'].includes(type);
    const needsCluster = ['pod', 'openshift'].includes(type);
    $('guide').textContent = notes[type];
    $('context').disabled = $('context').hidden = !contextual;
    $('extra').hidden = $('source').disabled = !(needsCluster || ['dpkg-status', 'dpkg-query', 'rpm-query', 'windows-dism'].includes(type));
    $('prompt').textContent = needsCluster ? 'Cluster name' : 'Operating system release';
    $('file').value = '';
    $('confirm').checked = false;
  }
  pick();
  input.onchange = pick;
  async function api(path, body) {
    const response = await fetch('/local/' + path, body === undefined ? {} : {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-Krino-Intent': 'local'},
      body: JSON.stringify(body),
    });
    if (response.status === 401) throw Error('Session expired. Return to the demo link to sign in again.');
    if (!response.ok) throw Error((await response.text()).slice(0, 240));
    return response.status === 204 ? null : response.json();
  }
  const el = (tag, value, cls) => {
    const node = document.createElement(tag);
    if (value) node.textContent = value;
    if (cls) node.className = cls;
    return node;
  };
  function render(job, jobs, analyst) {
    const entry = el('article');
    const header = el('div', '', 'row');
    header.append(el('h3', job.label || 'Job ' + job.id.slice(0,8)),
      el('span', job.state === 'complete' ? 'Processed' : job.state.replaceAll('_',' '),
        job.state === 'complete' ? 'badge' : 'badge warn'));
    entry.append(header, el('time', 'Submitted ' + new Date(job.created).toLocaleString()));
    if (job.captured) {
      entry.append(el('p', 'Captured ' + new Date(job.captured).toLocaleString() +
        ' · ' + job.instances + ' findings · ' + job.gaps + ' incomplete runs'));
      const actions = el('div', '', 'actions');
      const view = el('a', 'Open assessment →');
      view.href = '/local/report/' + job.id + '/view';
      actions.append(view);
      const earlier = jobs.filter(other => other.captured && other.scope === job.scope && Date.parse(other.captured) < Date.parse(job.captured));
      if (earlier.length) {
        const select = el('select');
        select.setAttribute('aria-label', 'Compare with an earlier capture');
        select.add(new Option('Compare with…', ''));
        for (const other of earlier) select.add(new Option(other.label + ' · ' +
          new Date(other.captured).toLocaleString() + ' · ' + other.id.slice(0,8), other.id));
        select.onchange = () => {
          if (select.value) location.assign('/local/compare/' + select.value + '/' + job.id + '/view');
        };
        actions.append(select);
      }
      entry.append(actions);
    } else if (analyst && ['running','queued'].includes(job.state)) {
      const cancel = el('button', 'Cancel job', 'quiet');
      cancel.onclick = async () => {
        try { await api('cancel/' + job.id, {}); } catch (e) { notice(e.message); }
        await refresh();
      };
      entry.append(cancel);
    } else if (['failed','cancelled','timed_out'].includes(job.state)) {
      entry.append(el('p', 'No usable assessment. Review the input and worker status before retrying.'));
    }
    return entry;
  }
  let generation = 0, timer, submitting = false;
  async function refresh() {
    const current = ++generation;
    clearTimeout(timer);
    try {
      const {jobs, limit, role} = await api('jobs');
      if (generation !== current) return;
      const analyst = role === 'analyst';
      $('role').textContent = analyst ? 'Analyst' : 'Reviewer';
      $('intake').hidden = !analyst;
      $('state').textContent = 'Worker connected';
      $('enqueue').disabled = submitting || !analyst || jobs.length >= limit;
      $('count').textContent = jobs.length + ' of ' + limit + ' evaluation jobs · Stored on this computer';
      $('list').replaceChildren(...jobs.map(j => render(j, jobs, analyst)));
      if (!jobs.length) $('list').append(el('p', 'No local assessments yet. The synthetic demo is kept separate.'));
      if (jobs.some(j => ['queued','running'].includes(j.state))) timer = setTimeout(refresh, 900);
    } catch (e) {
      $('enqueue').disabled = true;
      $('state').textContent = 'Connection lost';
      notice(e.message);
    }
  }
  $('refresh').onclick = () => { notice(''); refresh(); };
  $('submit').onsubmit = async event => {
    event.preventDefault();
    if (submitting) return;
    const file = $('file').files[0];
    if (!file || file.size < 1 || file.size > 4194304) return notice('Choose a non-empty file up to 4 MiB.');
    const values = { format: input.value };
    if (!$('context').disabled) Object.assign(values, {
      asset: $('asset').value, application: $('application').value,
      captured: new Date($('captured').value).toISOString(),
      source: $('source').disabled ? '' : $('source').value,
    });
    $('enqueue').disabled = true;
    submitting = true;
    notice('Validating file…');
    try {
      const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(Error('Cannot read file.'));
        reader.onload = () => resolve(reader.result.split(',').pop());
        reader.readAsDataURL(file);
      });
      const receipt = await api('submit', {...values, data});
      $('file').value = '';
      $('confirm').checked = false;
      notice('Submitted job ' + receipt.job.slice(0,8) + '.');
    } catch (e) { notice(e.message); }
    submitting = false;
    await refresh();
  };
  refresh();
})();
