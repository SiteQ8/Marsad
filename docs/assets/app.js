// The console: an overview, the findings, the assets and the import of a scan.
(function () {
  const app = document.getElementById('app');
  const LEVELS = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const STATES = { open: 'Open', triaged: 'Triaged', in_progress: 'In progress', remediated: 'Fixed', accepted: 'Accepted', false_positive: 'Not real' };
  const WAITING = ['open', 'triaged', 'in_progress'];
  const WEIGHT = { 4: 'Critical', 3: 'High', 2: 'Medium', 1: 'Low' };
  const PAGE = 12;
  const ICONS = {
    overview: 'M3 20h18M5 20a7 7 0 0 1 14 0M12 13V9m0 0 6-5',
    findings: 'M4 6h16M4 12h16M4 18h9',
    assets: 'M4 5h16v11H4zM9 20h6M12 16v4',
    scan: 'M12 4v11m0 0 4-4m-4 4-4-4M4 20h16',
  };
  const NAMES = { overview: 'Overview', findings: 'Findings', assets: 'Assets', scan: 'Import' };

  /* ---------- small helpers ---------- */
  // el('td', { class: 'score' }, 'text', node, ...) makes an element. text is always set as text, never as markup
  function el(tag, props, ...inside) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === undefined || v === false) continue;
      if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v === true ? '' : v);
    }
    n.append(...inside.filter((x) => x !== undefined && x !== null && x !== ''));
    return n;
  }
  function icon(name) {
    const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), p = document.createElementNS(s.namespaceURI, 'path');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('aria-hidden', 'true');
    p.setAttribute('d', ICONS[name]);
    s.append(p);
    return s;
  }
  const capital = (word) => word.charAt(0).toUpperCase() + word.slice(1);
  const thisYear = new Date().getFullYear();
  // the server writes its times in UTC and leaves the zone out
  const when = (iso) => new Date(/(Z|[+-]\d\d:\d\d)$/.test(iso) ? iso : iso + 'Z');
  function day(iso) {
    if (!iso) return 'No date';
    const d = when(iso);
    return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: d.getFullYear() === thisYear ? undefined : 'numeric' });
  }
  function age(iso) {
    const [now, then] = [new Date(), when(iso)].map((d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()));
    const days = Math.round((now - then) / 864e5);
    return 'first seen ' + (days < 1 ? 'today' : days === 1 ? 'yesterday' : days + ' days ago');
  }
  const ORDER = 'Highest score first. Equal scores go by CVSS, then by age, the oldest first.';
  const known = (cve, cvss, seen) => el('small', {}, cve && el('span', { class: 'whole-name' }, cve + ','), (cve ? ' ' : '') + 'CVSS\u00a0' + cvss.toFixed(1) + ', ', el('span', { class: 'whole-name' }, age(seen)));
  const level = (name) => el('span', { class: 'level ' + name }, name);
  const table = (heads, rows) => el('table', { class: 'stack' }, el('thead', {}, el('tr', {}, ...heads.map((h) => el('th', { scope: 'col' }, h)))), el('tbody', {}, ...rows));
  function say(text) {
    let t = document.getElementById('toast');
    if (!t) document.body.append(t = el('div', { id: 'toast', role: 'status' }));
    t.textContent = text;
    t.classList.add('on');
    clearTimeout(say.timer);
    say.timer = setTimeout(() => t.classList.remove('on'), 1800);
  }

  /* ---------- the overview ---------- */
  async function overview(pane) {
    const d = await API.overview(), t = d.totals, most = Math.max(1, ...Object.values(d.by_severity));
    const figure = (name, value, late) => el('div', {}, el('dt', {}, name), el('dd', { class: late && value ? 'late' : undefined }, String(value)));
    pane.append(
      el('h2', {}, 'Overview'),
      el('dl', { class: 'figures', id: 'figures' },
        figure('Open findings', t.open_findings), figure('Past their date', t.overdue, true), figure('Assets', t.assets),
        figure('Days to close one, on average', t.mttr_days ?? 'None closed')),
      el('div', { class: 'two' },
        el('section', { id: 'first' }, el('h3', {}, 'Fix these first'),
          d.top_risks.length ? table(['Score', 'Finding', 'Asset', 'Severity', 'State'], d.top_risks.map((r) => el('tr', {},
            el('td', { class: 'score' }, r.risk_score.toFixed(0)),
            el('td', {}, r.title, known(r.cve, r.cvss_score, r.first_seen)),
            el('td', { 'data-h': 'Asset', class: 'whole-name' }, r.asset),
            el('td', { 'data-h': 'Severity' }, level(r.severity)),
            el('td', { 'data-h': 'State', class: r.overdue ? 'late' : undefined }, el('span', {}, el('span', { class: 'whole-name' }, STATES[r.status] + (r.overdue ? ',' : '')), r.overdue ? ' late' : ''))))) : el('p', { class: 'none' }, 'Nothing is open.' + (t.assets ? '' : ' Import a scan to begin.')),
          d.top_risks.length > 0 && el('p', { class: 'note' }, ORDER) || ''),
        el('section', { id: 'levels' }, el('h3', {}, 'Open by severity'),
          el('ul', { class: 'bars' }, ...LEVELS.map((l) => el('li', { class: l }, el('span', {}, l), el('b', {}, String(d.by_severity[l] || 0)), el('i', { style: '--w: ' + (d.by_severity[l] || 0) / most })))),
          el('p', { class: 'note' }, 'The score is the CVSS out of 100, multiplied by how much the asset matters, and by 1.25 when it faces the internet. It stops at 100.'))));
  }

  /* ---------- the findings ---------- */
  let shown = PAGE;
  async function findings(pane) {
    const all = await API.findings();
    const q = el('input', { type: 'search', id: 'q', dir: 'auto', placeholder: 'a name, a CVE or an asset' });
    const sev = el('select', { id: 'sev' }, el('option', { value: '' }, 'All'), ...LEVELS.map((l) => el('option', {}, l)));
    const state = el('select', { id: 'state' }, el('option', { value: 'waiting' }, 'Still open'), el('option', { value: '' }, 'All'), ...Object.entries(STATES).map(([v, n]) => el('option', { value: v }, n)));
    const late = el('input', { type: 'checkbox', id: 'late' });
    const list = el('div', { id: 'rows' });
    shown = PAGE;

    function draw() {
      const text = q.value.trim().toLowerCase();
      const some = all.filter((f) => (!sev.value || f.severity === sev.value) && (!state.value || f.status === state.value || (state.value === 'waiting' && WAITING.includes(f.status))) && (!late.checked || f.overdue)
        && (!text || [f.title, f.cve_id, f.asset_name].join(' ').toLowerCase().includes(text)));
      const rows = some.slice(0, shown).map((f) => el('tr', {},
        el('td', { class: 'score' }, f.risk_score.toFixed(0)),
        el('td', {}, f.title, known(f.cve_id, f.cvss_score, f.first_seen)),
        el('td', { 'data-h': 'Asset', class: 'whole-name' }, f.asset_name),
        el('td', { 'data-h': 'Severity' }, level(f.severity)),
        el('td', { 'data-h': 'Fix by', class: f.overdue ? 'whole-name late' : 'whole-name' }, day(f.due_date) + (f.overdue ? ', late' : '')),
        el('td', { 'data-h': 'Owner' }, f.assigned_to || 'Nobody yet'),
        el('td', { 'data-h': 'State' }, el('select', { class: 'pick', disabled: !API.canWrite(), 'aria-label': 'State of ' + f.title + ' on ' + f.asset_name, onchange: (e) => move(f, e.target) },
          ...Object.entries(STATES).map(([v, n]) => el('option', { value: v, selected: v === f.status }, n))))));
      if (!some.length) return list.replaceChildren(el('p', { class: 'none', role: 'status' }, all.length ? 'No finding matches.' : 'There are no findings yet. Import a scan to begin.'));
      list.replaceChildren(table(['Score', 'Finding', 'Asset', 'Severity', 'Fix by', 'Owner', 'State'], rows),
        el('div', { class: 'under' }, el('span', {}, some.length + (some.length === 1 ? ' finding. ' : ' findings. ') + ORDER),
          some.length > shown && el('button', { type: 'button', class: 'btn', onclick: () => { shown = some.length; draw(); } }, 'Show all ' + some.length) || ''));
    }
    async function move(f, box) {
      try {
        await API.setStatus(f.id, box.value);
        f.status = box.value;
        f.overdue = WAITING.includes(f.status) && Boolean(f.due_date) && when(f.due_date) < new Date();
        say('Saved as ' + STATES[f.status].toLowerCase());
      } catch (e) { say(e.message); }
      draw();
    }
    [q, sev, state, late].forEach((n) => n.addEventListener('input', () => { shown = PAGE; draw(); }));
    pane.append(el('h2', {}, 'Findings'), el('p', { class: 'lead' }, 'One line for each vulnerability on each asset. Change the state as the work moves.'),
      el('form', { class: 'filters', id: 'filters', onsubmit: (e) => e.preventDefault() },
        el('label', { class: 'field wide' }, 'Search', q), el('label', { class: 'field' }, 'Severity', sev), el('label', { class: 'field' }, 'State', state),
        el('label', { class: 'tick' }, late, 'Late only')), list);
    draw();
  }

  /* ---------- the assets ---------- */
  async function assets(pane) {
    const all = await API.assets();
    pane.append(el('h2', {}, 'Assets'), el('p', { class: 'lead' }, 'What each asset is worth to the organisation, and whether the internet can reach it, decide how high its findings rank. One that a scan adds is Medium and Inside until you change it through the API.'),
      all.length ? el('div', { style: 'margin-top: 24px' }, table(['Asset', 'Kind', 'Environment', 'Business unit', 'Reached from', 'Matters'], all.map((a) => el('tr', {},
        el('td', {}, a.name, a.ip_address && el('small', {}, a.ip_address)),
        el('td', { 'data-h': 'Kind' }, a.asset_type),
        el('td', { 'data-h': 'Environment' }, capital(a.environment)),
        el('td', { 'data-h': 'Business unit' }, a.business_unit || 'Not set'),
        el('td', { 'data-h': 'Reached from' }, a.internet_facing ? 'The internet' : 'Inside'),
        el('td', { 'data-h': 'Matters' }, level(WEIGHT[a.criticality] || 'Medium')))))) : el('p', { class: 'none' }, 'There are no assets yet. The first scan you import adds them.'));
  }

  /* ---------- a scan ---------- */
  async function scan(pane) {
    const file = el('input', { type: 'file', accept: '.nessus,.csv,.xml', hidden: true });
    const said = el('p', { class: 'said', role: 'status' });
    async function take(f) {
      if (!f || API.demo) return;
      said.className = 'said';
      said.textContent = 'Reading ' + f.name;
      try {
        const r = await API.read(f);
        said.textContent = r.findings_created + (r.findings_created === 1 ? ' new finding' : ' new findings') + ', ' + r.findings_updated + ' seen again.';
      } catch (e) {
        said.className = 'said bad';
        said.textContent = e.message;
      }
      file.value = '';
    }
    file.addEventListener('change', () => take(file.files[0]));
    const box = el('div', { class: 'drop', id: 'drop' }, el('h3', { style: 'margin: 0' }, 'Drop a scan file here'),
      el('p', {}, 'A Nessus export (.nessus) or a CSV file. A finding that is already here is updated and not added twice, and one that was fixed and came back is opened again.'),
      el('button', { type: 'button', class: 'btn first', disabled: API.demo || !API.canWrite(), onclick: () => file.click() }, 'Choose a file'), file);
    box.addEventListener('dragover', (e) => { e.preventDefault(); box.classList.add('over'); });
    box.addEventListener('dragleave', () => box.classList.remove('over'));
    box.addEventListener('drop', (e) => { e.preventDefault(); box.classList.remove('over'); take(e.dataTransfer.files[0]); });
    pane.append(el('h2', {}, 'Import a scan'), el('p', { class: 'lead' }, API.demo ? 'This page has no server behind it, so it cannot read a file. On your own server it works like this.' : 'Marsad does not scan anything itself. It reads what your scanner found.'),
      box, said,
      el('section', { class: 'columns' }, el('h3', {}, 'The columns of a CSV file'), el('pre', {}, 'host,ip,cve,name,cvss_vector,port\nweb-1,192.0.2.9,CVE-2021-44228,Log4Shell,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H,8080'),
        el('p', { class: 'note' }, 'Also read when they are there: severity, description and remediation. A row with no vector keeps its severity and its date, but scores 0 and comes last.')));
  }

  /* ---------- moving between them ---------- */
  const parts = { overview, findings, assets, scan };
  const pane = el('div', { class: 'pane' });
  const nav = el('ul');
  async function open(name) {
    nav.querySelectorAll('button').forEach((b) => { if (b.dataset.view === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    const fresh = document.createDocumentFragment();
    try {
      await parts[name](fresh);
    } catch (e) {
      fresh.append(el('p', { class: 'said bad' }, e.message));
    }
    pane.replaceChildren(fresh);
  }
  function start() {
    Object.keys(parts).forEach((name) => nav.append(el('li', {}, el('button', { type: 'button', 'data-view': name, onclick: () => open(name) }, icon(name), NAMES[name]))));
    app.replaceChildren(el('nav', { class: 'side', id: 'side', 'aria-label': 'Console' },
      !API.demo && el('div', { class: 'brand' }, el('img', { src: 'assets/mark.svg', width: 40, height: 40, alt: '' }), 'Marsad') || '', nav,
      !API.demo && el('div', { class: 'who' }, API.user.name, el('span', {}, API.user.role), el('button', { type: 'button', onclick: () => location.reload() }, 'Sign out')) || ''), pane);
    app.hidden = false;
    return open('overview');
  }

  const form = document.getElementById('sign-in');
  if (!form) return start();
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = form.querySelector('.err');
    err.textContent = '';
    try {
      await API.login(form.elements.email.value.trim(), form.elements.password.value);
    } catch (x) {
      err.textContent = x.message;
      return;
    }
    document.getElementById('login').hidden = true;
    start();
  });
})();
