'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const input = $('format');
  const profiles = {'':'All applicable practices', hardening:'Security configuration', industry:'Industry practices', vendor:'Vendor guidance', operations:'Operational readiness', performance:'Resource management', resilience:'Availability and resilience', recovery:'Backup and recovery', lifecycle:'Lifecycle and support', compliance:'Compliance'};
  function choices(selector, keys) {
    selector.replaceChildren(...keys.map(key => new Option(profiles[key],key)));
  }
  choices($('profile'),Object.keys(profiles));
  for (const kind of ('container running_container oci_image container_image kubernetes k8s openshift openshift_virtualization vsphere esxi vcenter vmware nutanix aos ahv prism nkp rhel ubuntu debian linux linux_host windows_server active_directory postgresql database ai ai_workload ai_inference gpu aws azure gcp network storage ci_cd supply_chain service').split(' '))
    $('technology').add(new Option(kind.replaceAll('_',' '),kind));
  const notes = {
    vsphere:'Choose a sanitized dasConfig or toolsVersionStatus2 JSON export and enter the vSphere release. No live connection is made.',
    'oci-config':'Choose a sanitized OCI image configuration JSON, including os, architecture and config.User. Remove environment variables and credentials.',
    configuration: 'Choose a sanitized krino.configuration/v1 JSON export. Try testdata/practices.json for synthetic data. No credentials or scanner reports.',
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
    const contextual = !['results', 'snapshot', 'bundle', 'configuration'].includes(type);
    $('profileLabel').hidden = type !== 'configuration';
    $('techLabel').hidden = type !== 'configuration';
    const needsCluster = ['pod', 'openshift'].includes(type);
    $('policyLabel').hidden = !needsCluster;
    $('admission').replaceChildren(new Option('Unknown',''));
    if (needsCluster) $('admission').add(type==='pod' ?
      new Option('Restricted Linux · Kubernetes 1.22 or later','restricted-linux-1.22+') :
      new Option('Restricted-v2 · OpenShift 4.18','restricted-v2-4.18'));
    $('guide').textContent = notes[type];
    $('context').disabled = $('context').hidden = !contextual;
    $('extra').hidden = $('source').disabled = !(needsCluster || type === 'vsphere' || ['dpkg-status', 'dpkg-query', 'rpm-query', 'windows-dism'].includes(type));
    $('prompt').textContent = type === 'vsphere' ? 'vSphere version' : needsCluster ? 'Cluster name' : 'Operating system release';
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
    entry.append(header, el('div', job.origin, 'origin'), el('time', 'Submitted ' + new Date(job.created).toLocaleString()));
    if (job.captured) {
      entry.append(el('p', 'Captured ' + new Date(job.captured).toLocaleString() +
        ' · ' + (job.origin.startsWith('Native') ? 'Posture only' : job.instances + ' vulnerability findings') + ' · ' + job.gaps + ' incomplete runs'));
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
  function choose() {
    const worker = $('target').value === 'worker';
    const openshift = $('target').value === 'openshift';
    choices($('category'), ['', 'hardening','industry', ...(worker ? [] : ['operations','resilience','performance']), ...(openshift ? ['vendor'] : [])]);
    $('practiceValues').replaceChildren();
    if (!worker) {
      const fields = {read_only_root:'All root filesystems read-only', restricted_linux:'Restricted Linux pod required', non_root:'Non-root enforcement on every container', restricted_linux_122:'Restricted Linux on Kubernetes 1.22 or later', cap_limit:'ALL dropped with at most NET_BIND_SERVICE restored', no_api_access_needed:'No API access required', token_automount:'Service account token automount enabled',digest_pinned:'Images pinned by digest',requests:'CPU and memory requests declared',serves_traffic:'Receives traffic',readiness:'Readiness probes configured',grants_reviewed:'Role grants reviewed without flags'};
      if (openshift) Object.assign(fields,{restricted_v2:'Restricted-v2 required',privilege_gain:'Privilege escalation allowed'});
      for (const [key,label] of Object.entries(fields)) {
        const control = el('select');
        control.name = key;
        control.append(new Option('Unknown',''),new Option('Yes','true'),new Option('No','false'));
        const holder = el('label',label);
        holder.append(control);
        $('practiceValues').append(holder);
      }
    }
    $('workerSettings').disabled = $('workerSettings').hidden = !worker;
    $('workload').disabled = $('workload').hidden = worker;
  }
  $('target').onchange = choose;
  choose();
  function view(analyst) {
    const tab = ['#history','#health'].includes(location.hash) ? location.hash :
      !analyst ? '#history' : location.hash === '#native' ? '#native' : '#import';
    for (const item of document.querySelectorAll('.switch a')) {
      item.hidden = !analyst && ['#native','#import'].includes(item.hash);
      if (item.hash === tab) item.setAttribute('aria-current','page');
      else item.removeAttribute('aria-current');
    }
    $('intake').hidden = !analyst || ['#history','#health'].includes(tab);
    $('nativeForm').hidden = tab !== '#native';
    $('submit').hidden = tab !== '#import';
    $('system').hidden = tab !== '#health';
  }
  function progress(sample, analyst) {
    $('sampling').hidden = !sample.id;
    if (!sample.id) return;
    $('progress').max = sample.total;
    $('progress').value = sample.count;
    $('phase').textContent = 'Sampling worker · ' + sample.count + ' of ' + sample.total;
    $('cancel').hidden = !analyst;
    $('cancel').onclick = async () => {
      try { await api('cancel/' + sample.id, {}); notice('Sampling cancelled.'); }
      catch (e) { notice(e.message); }
      await refresh();
    };
  }
  let generation = 0, timer, submitting = false;
  async function refresh() {
    const current = ++generation;
    clearTimeout(timer);
    try {
      const {jobs, limit, role, sampling} = await api('jobs');
      if (generation !== current) return;
      const analyst = role === 'analyst';
      $('role').textContent = analyst ? 'Analyst' : 'Reviewer';
      view(analyst);
      progress(sampling, analyst);
      $('state').textContent = 'Worker connected';
      $('run').disabled = $('enqueue').disabled = submitting || !!sampling.id || !analyst || jobs.length >= limit;
      $('count').textContent = jobs.length + ' of ' + limit + ' evaluation jobs · Stored on this computer';
      $('list').replaceChildren(...jobs.map(j => render(j, jobs, analyst)));
      if (!jobs.length) $('list').append(el('p', 'No local assessments yet. The synthetic demo is kept separate.'));
      const pending = jobs.filter(j => ['queued','running'].includes(j.state)).length;
      if (!$('system').hidden) {
        const system = await api('system');
        if (generation !== current) return;
        $('metrics').textContent = 'PostgreSQL connected · Worker ' + system.state +
          ' · Last heartbeat ' + new Date(system.heartbeat).toLocaleTimeString() +
          ' · Budget ' + system.cpu + ' mCPU / ' + system.memory + ' MiB · ' + pending + ' jobs active or waiting';
      }
      if (sampling.id || pending || submitting) timer = setTimeout(refresh, 500);
      else if (!$('system').hidden) timer = setTimeout(refresh, 5000);
    } catch (e) {
      if (generation !== current) return;
      $('metrics').textContent = 'Health unavailable';
      $('run').disabled = $('enqueue').disabled = true;
      $('state').textContent = 'Connection lost';
      notice(e.message);
    }
  }
  window.addEventListener('hashchange', refresh);
  $('nativeForm').onsubmit = async event => {
    event.preventDefault();
    if (submitting) return;
    const kind = $('target').value;
    const body = {kind, category: $('category').value};
    if (kind === 'worker') body.samples = Number($('samples').value);
    else Object.assign(body, {
      configuration: {version:$('version').value,owner:$('owner').value,criticality:$('criticality').value,
        values:Object.fromEntries([...$('practiceValues').querySelectorAll('select')].filter(x=>x.value).map(x=>[x.name,x.value]))},
      application: $('appName').value, asset: $('workloadID').value, cluster: $('cluster').value,
      namespace: $('namespace').value, exposure: $('exposure').value,
      host_access: $('access').value ? $('access').value === 'yes' : null,
    });
    submitting = $('run').disabled = true;
    notice('Preparing native check…');
    clearTimeout(timer);
    timer = setTimeout(refresh, 200);
    try {
      const receipt = await api('native', body);
      notice('Job ' + receipt.job.slice(0,8) + ' submitted. Open the assessment to inspect checks.');
    } catch (e) { notice(e.message); }
    submitting = false;
    await refresh();
  };
  $('refresh').onclick = () => { notice(''); refresh(); };
  $('submit').onsubmit = async event => {
    event.preventDefault();
    if (submitting) return;
    const file = $('file').files[0];
    if (!file || file.size < 1 || file.size > 4194304) return notice('Choose a non-empty file up to 4 MiB.');
    const values = { format: input.value };
    if ($('admission').value) values.admission = $('admission').value;
    if (input.value === 'configuration') Object.assign(values,{category:$('profile').value,technology:$('technology').value});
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
