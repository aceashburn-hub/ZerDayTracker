const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const put = v => (v instanceof Raw ? v.s : Array.isArray(v) ? v.map(put).join('') : v === false || v == null ? '' : esc(v));
/** HTML template that escapes every value unless it is itself a template. */
const h = (parts, ...values) => new Raw(parts.reduce((out, p, i) => out + put(values[i - 1]) + p));
const draw = (id, raw) => { $(id).innerHTML = raw.s; };
const n = v => Number(v).toLocaleString('en-US');
const lowerFirst = s => s[0].toLowerCase() + s.slice(1);
const plural = (v, one, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`;

const GROUPS = [
  ['Verified fixed', '--verified', ['verified']], ['Installed, not yet verified', '--installed', ['awaiting', 'reboot']], ['In progress', '--progress', ['progress']],
  ['Failed', '--failed', ['failed']], ['Waiting', '--waiting', ['pending', 'nopatch', 'exception']], ['Unknown', '--unknown', ['unknown']],
];
const colour = Object.fromEntries(GROUPS.flatMap(([, c, list]) => list.map(s => [s, c])));
const swatch = c => h`<span class="sw" style="background:var(${c})"></span>`;
const status = (key, label) => h`<span class="stat">${swatch(colour[key])}${label}</span>`;

async function call(method, args = {}) {
  const response = await fetch(`api/${method}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-tracker': '1' }, body: JSON.stringify(args) });
  if (response.status === 401) { location.href = 'login.html'; return new Promise(() => {}); }
  const body = await response.json();
  if (!response.ok) throw new Error(body.error);
  return body;
}

let state, cve, playing = false, busy = false, offset = 0;
const choices = {};
const VIEWS = ['overview', 'patch-next', 'problems', 'ask', 'connections', 'activity'];
const view = () => (VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'overview');

let start;
const when = t => { const m = Math.round((Date.parse(t) - start) / 60000); const d = new Date(t); return state.simulated ? `Day ${Math.floor((m + 480) / 1440) + 1}, ${d.toISOString().slice(11, 16)}` : d.toLocaleString(); };
let noticeTimer;
function say(text) { $('notice').textContent = text; $('notice').hidden = false; clearTimeout(noticeTimer); noticeTimer = setTimeout(() => { $('notice').hidden = true; }, 7000); }

async function refresh() {
  state = await call('state', { cve });
  if (state.loading) return;
  cve = state.summary.cve;
  start = Date.parse(state.summary.publishedAt);
  await render();
}

async function render() {
  const s = state;
  $('sim-controls').hidden = !s.simulated;
  $('clock').textContent = when(s.now);
  $('play').textContent = playing ? 'Pause' : 'Play';
  $('auto').checked = s.autoApprove;
  for (const a of $('nav').children) {
    const name = a.hash.slice(1);
    a.toggleAttribute('aria-current', name === view());
    const count = { overview: s.proposals.length, problems: s.issueCount }[name];
    a.innerHTML = h`${{ overview: 'Overview', 'patch-next': 'Patch next', problems: 'Problems', ask: 'Ask Claude', connections: 'Connections', activity: 'Activity' }[name]}${count ? h`<b title="${name === 'overview' ? 'Approvals waiting' : 'Open problems'}">${count}</b>` : ''}`.s;
  }
  for (const v of VIEWS) $(`view-${v}`).hidden = v !== view();
  if (s.errors.length) say(`${s.errors[0]}. Showing the last good data.`);
  $('picker').hidden = ['ask', 'connections', 'activity'].includes(view());
  draw('picker', h`${s.vulnerabilities.map(v => h`<button data-do="cve" data-id="${v.cve}" aria-pressed="${v.cve === cve}"><b>${v.title}</b><small>${v.cve} · CVSS ${v.cvss} · ${n(v.affected)} servers</small><span class="track"><i style="width:${v.verified / v.affected * 100}%"></i></span></button>`)}`);
  await { overview: overview, 'patch-next': servers, problems, ask, connections, activity }[view()]();
}

function overview() {
  const v = state.summary;
  const c = v.counts;
  const waiting = [...state.proposals].sort((a, b) => (b.cve === cve) - (a.cve === cve));
  const [fix, hot] = [v.affected, v.exposed];
  draw('overview-body', h`
  <div class="stage"><div>
    <p class="finding">${n(c.verified)} of ${n(v.affected)} servers verified fixed</p>
    <p class="soft">${v.patch ? `${v.patch.kb} released ${when(v.patch.releasedAt)}.` : `No patch exists yet. ${n(v.workaroundApplied)} servers have the workaround.`} ${v.knownExploited ? 'Attackers are using this flaw.' : 'No known attacks yet.'} ${v.overdue ? `${plural(v.overdue, 'server')} past deadline.` : ''}</p>
    <div class="chart" id="chart"></div>
    <div class="statuses">${Object.entries(state.statuses).filter(([k]) => c[k]).map(([k, label]) => h`<button data-do="status" data-id="${k}">${swatch(colour[k])}<span>${label}</span><b>${n(c[k])}</b></button>`)}</div>
  </div>
  <div class="side"><h3>${waiting.length ? 'Waiting for your approval' : 'Nothing to approve'}</h3>
    ${state.breached.length > 0 && h`<div class="card alert"><b>${plural(state.breached.length, 'server')} may already be breached</b><p>Patching does not remove an attacker. Investigate ${state.breached.map((b, i) => h`${i ? ', ' : ''}<button class="link" data-do="server" data-id="${b.id}">${b.name}</button>`)}.</p></div>`}
    ${waiting.map(p => h`<div class="card"><div><b>${p.title}</b><br><small>${p.cve} · suggested by ${p.by}${p.risk ? ` · ${p.risk} risk` : ''}</small></div><p>${p.reason}</p><div class="actions"><button class="main" data-do="approve" data-id="${p.id}">Approve</button><button data-do="reject" data-id="${p.id}">Reject</button></div></div>`)}
    ${!waiting.length && h`<p class="soft">${c.progress ? 'A patch wave is running. The next one is suggested when it ends.' : state.issueCount ? 'The remaining servers are blocked. See Problems.' : 'Move the clock forward to see the next step.'}</p>`}
  </div></div>
  <div class="order"><h2>Which servers go first</h2>
    <div class="bar"><span>CVSS score alone</span><span><i style="width:80%"></i><b>${n(fix)} tied at ${v.cvss}</b></span></div>
    <div class="bar hot"><span>Tier 1, due in 3 days</span><span><i style="width:${80 * v.tiers[0].total / fix}%"></i><b>${n(v.tiers[0].total)}</b></span></div>
    <div class="bar hot"><span>Reachable from the internet, first in line</span><span><i style="width:${80 * hot / fix}%"></i><b>${n(hot)}</b></span></div>
    <div class="bar hot"><span>Signs of a successful attack, at the very top</span><span><i style="width:${80 * v.compromised.length / fix}%"></i><b>${v.compromised.length}</b></span></div>
    ${v.untagged > 0 && h`<p class="soft">${plural(v.untagged, 'server has', 'servers have')} no criticality tag, so the tracker treats them as critical.</p>`}
  </div>`);
  chart();
  effort();
  threats();
}

/** The real CISA list, loaded once per visit. */
async function threats() {
  if (threats.loaded) return;
  threats.loaded = true;
  try {
    const t = await call('threats');
    draw('threats', h`<div class="titlebar"><h2>Real Microsoft flaws that attackers are using now</h2><span class="badge live">Live</span></div>
      <p class="soft">From <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">CISA’s public list</a>, version ${t.catalogVersion}. These are separate from the simulated servers above.</p>
      <table class="stack"><thead><tr><th>Vulnerability</th><th>What it is</th><th>Added</th><th>CISA deadline</th></tr></thead><tbody>${t.vulnerabilities.map(v => h`<tr><td class="keep" data-l="ID">${v.cve}</td><td data-l="What"><span><b>${v.name}</b>${v.ransomware && h`<br><small>Used in ransomware attacks</small>`}</span></td><td class="keep" data-l="Added">${v.added}</td><td class="keep" data-l="Deadline">${v.due}</td></tr>`)}</tbody></table>`);
  } catch (error) { threats.loaded = false; draw('threats', h`<p class="soft">CISA’s live list could not be loaded just now: ${error.message}</p>`); }
}

function chart() {
  const box = $('chart');
  const data = state.timeline;
  if (!box || !box.clientWidth) return;
  const W = box.clientWidth, H = W < 560 ? 230 : 300, left = 44, base = H - 26, top = 8;
  const t0 = data[0].time, t1 = Math.max(data.at(-1).time, t0 + 3600000);
  const max = state.summary.affected;
  const x = t => left + (t - t0) / (t1 - t0) * (W - left - 4);
  const y = v => base - v / max * (base - top);
  const sum = (d, keys) => keys.reduce((a, k) => a + d[k], 0);
  let lower = data.map(() => 0);
  const layers = GROUPS.map(([label, c, keys]) => {
    const upper = data.map((d, i) => lower[i] + sum(d, keys));
    const path = `M${data.map((d, i) => `${x(d.time).toFixed(1)},${y(upper[i]).toFixed(1)}`).join('L')}L${data.map((d, i) => `${x(d.time).toFixed(1)},${y(lower[i]).toFixed(1)}`).reverse().join('L')}Z`;
    lower = upper;
    return h`<path d="${path}" fill="var(${c})" stroke="var(--bg)" stroke-width="1"><title>${label}</title></path>`;
  });
  const hours = (t1 - t0) / 3600000;
  const every = [0.5, 1, 2, 4, 6, 12, 24, 48, 96, 192].find(e => hours / e <= (W < 560 ? 4 : 7)) ?? 384;
  const ticks = Array.from({ length: Math.floor(hours / every) + 1 }, (_, i) => i * every);
  box.innerHTML = h`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Servers by status over time. Current values are listed below the chart.">
    ${[0, 0.5, 1].map(f => h`<text x="${left - 8}" y="${y(max * f) + (f === 1 ? 10 : 4)}" text-anchor="end">${n(Math.round(max * f))}</text>`)}
    ${layers}${ticks.map(k => h`<text x="${x(t0 + k * 3600000)}" y="${H - 6}" text-anchor="${k === 0 ? 'start' : x(t0 + k * 3600000) > W - 30 ? 'end' : 'middle'}">${k === 0 ? 'Alert' : `${k} h`}</text>`)}
    <line id="cross" y1="${top}" y2="${base}" stroke="var(--ink)" visibility="hidden"/></svg><div class="tip" id="tip" hidden></div>`.s;
  box.onpointermove = e => {
    const px = e.clientX - box.getBoundingClientRect().left;
    const d = data.reduce((a, b) => (Math.abs(x(b.time) - px) < Math.abs(x(a.time) - px) ? b : a));
    $('cross').setAttribute('x1', x(d.time)); $('cross').setAttribute('x2', x(d.time)); $('cross').setAttribute('visibility', 'visible');
    $('tip').innerHTML = h`<b>${when(new Date(d.time).toISOString())}</b>${GROUPS.filter(g => sum(d, g[2])).map(([label, c, keys]) => h`<br>${swatch(c)} ${label}: ${n(sum(d, keys))}`)}`.s;
    $('tip').hidden = false;
    $('tip').style.left = `${Math.max(0, x(d.time) > W / 2 ? x(d.time) - $('tip').offsetWidth - 12 : x(d.time) + 12)}px`;
  };
  box.onpointerleave = () => { $('tip').hidden = true; $('cross').setAttribute('visibility', 'hidden'); };
}

function effort() {
  const [minutes, rounds, rate] = ['effort-minutes', 'effort-rounds', 'effort-rate'].map(id => Math.max(0, Number($(id).value) || 0));
  const hours = state.summary.affected * minutes * rounds / 60;
  $('effort-result').textContent = `${n(Math.round(hours))} hours of checking, about ${n(Math.round(hours * rate))} in staff cost, for ${n(state.summary.affected)} servers`;
}

async function servers() {
  const options = h`<option value="">Not yet fixed</option>${Object.entries(state.statuses).map(([k, l]) => h`<option value="${k}">${l}</option>`)}`.s;
  if (!$('f-status').options.length) $('f-status').innerHTML = options;
  if (servers.want !== undefined) { $('f-status').value = servers.want; servers.want = undefined; }
  const { rows, total } = await call('servers', { cve, status: $('f-status').value || undefined, tier: Number($('f-tier').value) || undefined, search: $('f-search').value || undefined, offset, limit: 25 });
  if (offset && !rows.length) { offset = 0; return servers(); }
  draw('servers', !total ? h`<p>No servers match these filters.</p>` : h`<table class="stack"><thead><tr><th>Order</th><th>Server</th><th>Why it ranks here</th><th>Status</th><th>Due</th></tr></thead><tbody>
    ${rows.map(r => h`<tr><td class="num" data-l="Order">${n(r.rank)}</td><td data-l="Server"><span><button class="link" data-do="server" data-id="${r.serverId}">${r.name}</button><br><small>${r.application}, ${r.environment}</small></span></td>
      <td data-l="Why"><span><b>Tier ${r.tier}.</b> ${r.reasons.join('. ')}.</span></td><td data-l="Status"><span>${status(r.status, r.statusLabel)}${r.problem && h`<br><small>${r.problem}${r.fixing ? '. Fix running' : ''}</small>`}${r.workaround && h`<br><small>Workaround applied</small>`}</span></td><td data-l="Due">${r.due ? when(r.due) : 'Normal cycle'}</td></tr>`)}</tbody></table>
    <div class="pager"><button data-do="page" data-id="-25" ${offset ? '' : new Raw('disabled')}>Previous</button><span>${n(offset + 1)} to ${n(offset + rows.length)} of ${n(total)}</span><button data-do="page" data-id="25" ${offset + 25 < total ? '' : new Raw('disabled')}>Next</button></div>`);
}

function problems() {
  if ($('problems-body').contains(document.activeElement) && document.activeElement.tagName === 'SELECT') return; // do not close an open list
  draw('problems-body', !state.issues.length ? h`<p>Nothing is blocked for ${cve}.</p>` : h`${state.issues.map(g => {
    const e = g.explanation;
    const suggested = e && e.fix !== 'none' ? e.fix : g.fix;
    const chosen = choices[g.id] ?? suggested ?? '';
    return h`<article class="problem"><div>
      <h3>${g.title}</h3><p>${plural(g.servers, 'server')}, ${n(g.tier1)} in Tier 1. For example ${g.sample.join(', ')}.</p>
      ${g.evidence?.map(x => h`<code>${x.code}: ${x.message}</code>`)}
      ${g.fixing > 0 && h`<p class="soft">A fix is running on ${plural(g.fixing, 'server')}.</p>`}
    </div><div>
      ${e ? h`<div class="claude"><b>Claude’s saved reading, ${e.confidence} confidence</b><p>${e.cause}</p><p>${e.why}</p><p><b>Check first:</b> ${e.caution}</p><small>Based on: “${e.evidence}”. Written in advance. Ask in the Claude app for a live reading.</small></div>`
        : g.known ? h`<p>This is a known cause. Suggested fix: ${g.fix ? lowerFirst(state.fixes[g.fix].label) : 'check the server by hand'}.</p>` : h`<p>This error is not in the table of known causes. Let Claude read it, or choose a fix yourself.</p>`}
      ${!e && g.saved && h`<div class="actions"><button data-do="explain" data-id="${g.id}">Show Claude’s explanation</button></div>`}
      ${g.proposal ? h`<div class="actions"><button class="main" data-do="approve" data-id="${g.proposal}">Approve ${g.proposal}</button><button data-do="reject" data-id="${g.proposal}">Reject</button></div>`
        : g.fixing < g.servers && h`<div class="actions"><label class="field">Fix <select data-choice="${g.id}"><option value="">Choose</option>${Object.entries(state.fixes).filter(([, f]) => !f.workaround).map(([id, f]) => h`<option value="${id}" ${id === chosen ? new Raw('selected') : ''}>${f.label}</option>`)}</select></label><button data-do="fix" data-id="${g.id}">Request approval</button></div>`}
    </div></article>`;
  })}`);
}

const QUESTIONS = ['Which servers should we patch first, and why?', 'What is blocking the remaining servers? Explain any unfamiliar error and suggest a fix.', 'Were any servers attacked before they were patched?', 'Which real Microsoft flaws did CISA add this month?', 'Write a five-sentence update for the board.'];
function ask() {
  const { address, hosted } = state.mcp;
  draw('ask-body', h`<p>Ask in the Claude app. Claude looks the facts up here over MCP, and your own Claude plan covers the use. It can only read. Every change is approved on this dashboard.</p>
    ${!hosted && h`<p class="card alert">This copy runs on your own computer, so the Claude app cannot reach it. Use the hosted address for this part.</p>`}
    <div class="flow"><div class="card"><h3>1. Add the connector</h3><p>In Claude, open <a href="https://claude.ai/customize/connectors" target="_blank" rel="noreferrer">Connectors</a>, choose Add, then Add custom connector.</p></div>
    <div class="card"><h3>2. Paste the address</h3><p class="code">${address}</p><button data-do="copy" data-id="${address}">Copy address</button></div>
    <div class="card"><h3>3. Paste the key</h3><p>Choose API key as the sign-in method, sent as “Authorization: Bearer”. The key is MCP_KEY in your hosting settings.</p></div></div>
    <h3>Questions to try</h3><ul class="log ask">${QUESTIONS.map(q => h`<li><span>${q}</span><button data-do="copy" data-id="${q}">Copy</button></li>`)}</ul>`);
}

async function connections() {
  const c = await call('connections');
  draw('connections-body', h`<p>Each source is a separate MCP server. Reading and changing use different credentials. To use a real product, point its entry at that product’s MCP server and map its fields.</p>
    <div class="flow">${c.servers.map(s => h`<div class="card"><div class="titlebar"><h3>${s.title}</h3>${s.live ? h`<span class="badge live">Live</span>` : h`<span class="badge">Simulated</span>`}</div><small>${s.tools.join(', ')}</small><p><b>${n(s.calls)}</b> ${s.calls === 1 ? 'call' : 'calls'}${s.failed ? `, ${n(s.failed)} failed` : ''}</p></div>`)}</div>
    <h3>Asked by Claude</h3>${c.clientCalls.length ? h`<ul class="log">${c.clientCalls.slice(0, 10).map(x => h`<li><time>${new Date(x.at).toLocaleTimeString()}</time><span>${x.server === 'tracker' ? 'Tracker' : x.server}: ${x.tool.replaceAll('_', ' ')}${x.error && h`. Failed: ${x.error}`}</span></li>`)}</ul>` : h`<p class="soft">Nothing yet. Connect the Claude app and ask a question to see its lookups here.</p>`}
    <h3>Latest calls by the tracker</h3><table class="stack"><thead><tr><th>Source</th><th>Tool</th><th>Access</th><th>Rows</th><th>Time</th></tr></thead><tbody>${c.calls.slice(0, 20).map(x => h`<tr><td data-l="Source">${x.server}</td><td data-l="Tool">${x.tool}</td><td data-l="Access">${x.write ? 'Change, approved' : 'Read'}</td><td class="num" data-l="Rows">${x.error ?? x.rows ?? ''}</td><td class="num" data-l="Time">${x.ms} ms</td></tr>`)}</tbody></table>`);
}

async function activity() {
  const { entries, tickets } = await call('audit', { limit: 100 });
  draw('activity-body', h`${tickets.length > 0 && h`<h3>Tickets</h3><ul class="log">${tickets.map(t => h`<li><b>${t.id}</b><span>${t.summary}. ${t.team}. ${t.status}.</span></li>`)}</ul><br>`}<ul class="log">${entries.map(e => h`<li><time>${when(e.time)}</time><span>${e.text}</span></li>`)}</ul>`);
}

async function detail(serverId) {
  const s = await call('server', { serverId });
  draw('detail-body', h`<div class="titlebar"><h2>${s.name}</h2><button data-do="close">Close</button></div>
    <dl class="facts"><dt>Role</dt><dd>${s.sqlVersion ?? s.role} on ${s.os}</dd><dt>Application</dt><dd>${s.tags.Application}, ${s.tags.Environment}</dd><dt>Criticality</dt><dd>${s.tags.Criticality ?? 'Not tagged'}</dd><dt>Owner</dt><dd>${s.tags.Owner}</dd><dt>Power</dt><dd>${s.powerState}</dd>${s.tags.PatchGroup && h`<dt>SQL pair</dt><dd>${s.tags.PatchGroup}</dd>`}</dl>
    ${s.records.map(r => h`<div class="problem"><div><h3>${r.title}</h3><small>${r.cve}, position ${n(r.rank)}</small>${status(r.status, r.statusLabel)}<p>${r.reasons.join('. ')}.</p>${r.exception && h`<p>Risk accepted until ${when(r.exception.until)}: ${r.exception.reason}</p>`}
      ${r.patchRun?.errorDetails?.map(x => h`<code>${x.code}: ${x.message}</code>`)}</div>
      <div><ul class="log">${r.history.map(x => h`<li><time>${when(x.time)}</time><span>${state.statuses[x.status]}</span></li>`)}</ul><small>Last Wiz scan ${r.wiz ? when(r.wiz.lastScannedAt) : 'not found'}</small>
      ${!['verified', 'exception'].includes(r.status) && h`<form class="actions" data-exception="${r.cve}" data-server="${s.id}"><input name="reason" id="reason-${r.cve}" aria-label="Reason for accepting the risk" placeholder="Reason" required maxlength="200"><button>Accept risk for 30 days</button></form>`}</div></div>`)}`);
  if (!$('detail').open) $('detail').showModal();
}

async function act(run) { try { await run(); } catch (error) { say(error.message); } await refresh(); }
const actions = {
  play: async () => { playing = !playing; await render(); if (playing) tick(); },
  hour: () => move(60),
  reset: () => act(async () => { playing = false; offset = 0; await call('reset'); }),
  cve: async id => { cve = id; offset = 0; await refresh(); },
  status: id => { servers.want = id; offset = 0; location.hash = 'patch-next'; },
  page: async d => { offset = Math.max(0, offset + Number(d)); await servers(); },
  server: id => detail(id), close: () => $('detail').close(),
  approve: id => act(async () => { await call('approve', { id }); say('Approved. Move the clock forward to see it run.'); }),
  reject: id => act(() => call('reject', { id })),
  fix: id => act(async () => { const g = state.issues.find(x => x.id === id); const fix = document.querySelector(`[data-choice="${CSS.escape(id)}"]`).value; if (!fix) throw new Error('Choose a fix first'); await call('proposeFix', { issueId: g.id, fix }); delete choices[id]; }),
  explain: id => act(() => call('explain', { issueId: id })),
  copy: async text => { await navigator.clipboard.writeText(text); say('Copied'); },
};
async function move(minutes) {
  if (busy) return;
  busy = true;
  try { await call('simulate', { minutes }); await refresh(); } catch (error) { playing = false; say(error.message); }
  busy = false;
}
async function tick() { while (playing) { await move(Number($('speed').value)); await new Promise(r => setTimeout(r, 900)); } }

document.addEventListener('click', e => { const b = e.target.closest('[data-do]'); if (b && !b.disabled) Promise.resolve(actions[b.dataset.do](b.dataset.id)).catch(error => say(error.message)); });
document.addEventListener('submit', e => {
  e.preventDefault();
  const { exception, server } = e.target.dataset;
  if (exception) act(async () => { await call('addException', { cve: exception, serverId: server, reason: new FormData(e.target).get('reason'), days: 30 }); await refresh(); await detail(server); });
});
document.addEventListener('change', e => { if (e.target.dataset.choice) { choices[e.target.dataset.choice] = e.target.value; e.target.blur(); } });
$('auto').addEventListener('change', e => act(() => call('setAutoApprove', { on: e.target.checked })));
for (const id of ['f-status', 'f-tier', 'f-search']) $(id).addEventListener('input', () => { offset = 0; servers(); });
for (const id of ['effort-minutes', 'effort-rounds', 'effort-rate']) $(id).addEventListener('input', effort);
addEventListener('hashchange', () => { if (state?.summary) render(); scrollTo(0, 0); });
new ResizeObserver(() => { if (state?.summary && view() === 'overview') chart(); }).observe($('view-overview'));

try { await refresh(); } catch (error) { $('overview-body').textContent = `The demo could not start: ${error.message}`; }
// Keep up with changes made elsewhere, such as in another window.
setInterval(() => { if (!playing && !busy && !document.hidden && !$('detail').open) refresh().catch(error => say(error.message)); }, 15000);
