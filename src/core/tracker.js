// Joins the sources into one record per server and vulnerability, plans patch waves, and runs approved work.
import { compareItems, DAY, diagnose, EXCEPTION_REASONS, FIXES, reasonsFor, STATUSES, statusFor, tierFor, TIERS } from './rules.js';
import * as sources from './sources.js';

const WAVE = 250;
const PILOT = 20;
const PILOT_PASS = 0.8;
const HOUR = 3600000;
const groupBy = (rows, key) => { const m = new Map(); for (const r of rows) (m.get(r[key]) ?? m.set(r[key], []).get(r[key])).push(r); return m; };
const DONE = new Set(['verified', 'awaiting', 'reboot']);

export class Tracker {
  constructor({ connectors, clock, onAudit = () => {} }) {
    this.connectors = connectors;
    this.clock = clock;
    this.onAudit = onAudit;
    this.vulns = new Map(); // cve -> {advisory, items, timeline, pilot}
    this.servers = new Map();
    this.proposals = [];
    this.audit = [];
    this.tickets = [];
    this.exceptions = new Map();
    this.explanations = new Map(); // issue id -> Claude's explanation
    this.autoApprove = false;
    this.errors = [];
    this.lastRefresh = null;
    this.queue = Promise.resolve();
  }

  /** Refreshes and approvals run one at a time, so nothing acts on half-updated records. */
  #serial(task) {
    const result = this.queue.then(task);
    this.queue = result.catch(() => {});
    return result;
  }
  refresh() { return this.#serial(() => this.#refresh()); }

  log(kind, text, detail = {}) {
    const entry = { time: new Date(this.clock()).toISOString(), kind, text, ...detail };
    this.audit.push(entry);
    if (this.audit.length > 2000) this.audit.shift();
    this.onAudit(entry);
  }

  async #refresh() {
    const c = this.connectors;
    const now = this.clock();
    try {
      const [servers, advisories, remediations, tickets] = await Promise.all([sources.readServers(c), sources.readAdvisories(c), sources.readRemediations(c), sources.readTickets(c)]);
      const results = await Promise.all(advisories.map(async advisory => {
        const { cve, patch } = advisory;
        const [devices, findings, signals, runs] = await Promise.all([sources.readDevices(c, cve), sources.readFindings(c, cve), sources.readSignals(c, cve), patch ? sources.readRuns(c, patch.kb) : []]);
        return { advisory, devices, findings, signals, runs };
      }));
      // Everything arrived, so replace the old picture in one go.
      this.servers = new Map(servers.map(s => [s.id, s]));
      this.tickets = tickets;
      this.errors = [];
      const fixes = groupBy(remediations, 'serverId');
      for (const r of results) this.#join(r, fixes, now);
      this.lastRefresh = now;
    } catch (error) {
      // Keep the last good picture and say it is stale. Never guess.
      this.errors = [`Refresh failed: ${error.message}`];
      this.log('error', this.errors[0]);
      return;
    }
    for (const cve of this.vulns.keys()) this.#plan(cve);
    if (this.autoApprove) {
      for (const p of this.proposals.filter(p => p.state === 'waiting' && !p.needsPerson)) await this.#approve(p, 'Demo auto-approval');
    }
  }

  #join({ advisory, devices, findings, signals, runs }, fixes, now) {
    let vuln = this.vulns.get(advisory.cve);
    if (!vuln) {
      vuln = { advisory, items: new Map(), timeline: [], detectedAt: now };
      this.vulns.set(advisory.cve, vuln);
      this.log('alert', `${advisory.cve} detected: ${advisory.title}`, { cve: advisory.cve });
    } else {
      if (!vuln.advisory.knownExploited && advisory.knownExploited) this.log('alert', `${advisory.cve} is now known to be exploited. Servers were ranked again.`, { cve: advisory.cve });
      if (!vuln.advisory.patch && advisory.patch) this.log('alert', `${advisory.patch.kb} is now available for ${advisory.cve}.`, { cve: advisory.cve });
      vuln.advisory = advisory;
    }
    const device = new Map(devices.map(d => [d.serverId, d]));
    const finding = new Map(findings.map(f => [f.serverId, f]));
    const run = new Map(runs.map(r => [r.serverId, r]));
    const events = groupBy(signals, 'serverId');
    // Once affected, a server stays on the list even if a source stops reporting it.
    const ids = new Set([...vuln.items.keys(), ...device.keys(), ...finding.keys()]);
    for (const id of ids) {
      const server = this.servers.get(id);
      if (!server) continue;
      const f = finding.get(id);
      const d = device.get(id);
      const seen = events.get(id) ?? [];
      const behindWaf = server.tags.InternetApp === 'Yes';
      const latestFix = (fixes.get(id) ?? []).filter(r => r.finishedAt && !FIXES[r.action]?.workaround).map(r => r.finishedAt).sort().at(-1) ?? null;
      const old = vuln.items.get(id);
      const item = {
        cve: advisory.cve, serverId: id, criticality: server.tags.Criticality ?? null, behindWaf,
        exposed: behindWaf || server.publicIp || !!f?.internetExposed || !!d?.isInternetFacing,
        compromised: seen.some(e => e.type === 'success-indicator'), attacked: seen.length > 0,
        run: run.get(id) ?? null, finding: f ?? null, lastSeen: d?.lastSeen ?? null,
        workaround: (fixes.get(id) ?? []).some(r => r.finishedAt && r.action === advisory.workaround?.action),
        fixing: (fixes.get(id) ?? []).some(r => !r.finishedAt),
        history: old?.history ?? [],
      };
      item.tier = tierFor({ knownExploited: advisory.knownExploited, exposed: item.exposed, automatable: advisory.automatable, totalControl: advisory.technicalImpact == null ? null : advisory.technicalImpact === 'total', compromised: item.compromised });
      Object.assign(item, statusFor({ now, exceptionUntil: this.exceptions.get(`${advisory.cve}|${id}`)?.until, powerState: server.powerState, lastSeen: item.lastSeen, run: item.run, finding: f, fixedAt: latestFix, patchAvailable: !!advisory.patch }));
      if (item.issue) item.diagnosis = diagnose(item.issue, item.run);
      const days = TIERS[item.tier].deadlineDays;
      item.due = days && Date.parse(advisory.patch?.releasedAt ?? advisory.publishedAt) + days * DAY;
      if (old?.status !== item.status) item.history = [...item.history, { time: new Date(now).toISOString(), status: item.status }];
      if (item.compromised && !old?.compromised) this.log('alert', `${server.name} shows signs of a successful attack. Investigate it as well as patching it.`, { cve: advisory.cve, serverId: id });
      vuln.items.set(id, item);
    }
    vuln.ranked = [...vuln.items.values()].sort(compareItems);
    vuln.timeline.push({ time: now, ...this.counts(advisory.cve) });
    if (vuln.timeline.length > 600) vuln.timeline = vuln.timeline.filter((_, i) => i % 2 === 0 || i > 500);
  }

  counts(cve) {
    const counts = Object.fromEntries(Object.keys(STATUSES).map(s => [s, 0]));
    for (const i of this.vulns.get(cve).items.values()) counts[i.status]++;
    return counts;
  }

  /** Suggest the next patch wave, or the workaround when there is no patch. One open suggestion per vulnerability. */
  #plan(cve) {
    const vuln = this.vulns.get(cve);
    const { advisory } = vuln;
    if (this.proposals.some(p => p.cve === cve && p.kind !== 'fix' && p.state === 'waiting')) return;
    if (!advisory.patch) {
      if (!advisory.workaround) return;
      const targets = vuln.ranked.filter(i => i.status === 'nopatch' && !i.workaround && !i.fixing).slice(0, WAVE);
      if (targets.length) this.#propose({ kind: 'workaround', cve, action: advisory.workaround.action, serverIds: targets.map(i => i.serverId), title: `${advisory.workaround.label} on ${targets.length} servers`, reason: 'No patch exists yet. The vendor advises this workaround.', by: 'Tracker rules' });
      return;
    }
    if (vuln.ranked.some(i => i.status === 'progress')) return;
    const ready = vuln.ranked.filter(i => i.status === 'pending' && !i.issue && !i.fixing);
    if (!ready.length) return;
    const waves = this.proposals.filter(p => p.cve === cve && p.kind === 'patch' && p.state === 'done');
    const pilot = waves.find(p => p.pilot);
    let chosen;
    let extra = {};
    if (!pilot) {
      const test = ready.filter(i => this.servers.get(i.serverId).tags.Environment === 'Test');
      chosen = this.#separatePairs(cve, test.length >= PILOT ? test : ready).slice(0, PILOT);
      extra = { pilot: true, title: `Pilot: patch ${chosen.length} ${test.length >= PILOT ? 'test' : ''} servers`.replace('  ', ' '), reason: `A small group first. The next wave is suggested only if at least ${PILOT_PASS * 100}% install cleanly.` };
    } else {
      const result = pilot.serverIds.map(id => vuln.items.get(id));
      const passed = result.filter(i => DONE.has(i.status)).length / result.length;
      if (passed < PILOT_PASS && !pilot.overridden) {
        extra = { needsPerson: true, overridesPilot: pilot.id };
      }
      chosen = this.#separatePairs(cve, ready).slice(0, WAVE);
      const urgent = chosen.filter(i => i.tier === 1).length;
      extra = { ...extra, title: `Wave ${waves.length}: patch ${chosen.length} servers`, reason: `${extra.needsPerson ? `Only ${Math.round(passed * 100)}% of the pilot installed cleanly, so a person must decide. ` : ''}${urgent ? `${urgent} are Tier 1. ` : ''}Highest risk first${chosen.some(i => this.servers.get(i.serverId).tags.PatchGroup) ? ', with SQL pairs kept in separate waves' : ''}.` };
    }
    if (chosen.length) this.#propose({ kind: 'patch', cve, kb: advisory.patch.kb, serverIds: chosen.map(i => i.serverId), by: 'Tracker rules', ...extra });
  }

  /** Never patch both members of a SQL availability group at once. */
  #separatePairs(cve, items) {
    const groupOf = id => this.servers.get(id).tags.PatchGroup?.split('/')[0];
    const busy = new Set([...this.vulns.values()].flatMap(v => [...v.items.values()]).filter(i => i.status === 'progress' || i.status === 'reboot').map(i => groupOf(i.serverId)).filter(Boolean));
    return items.filter(i => { const g = groupOf(i.serverId); if (!g) return true; if (busy.has(g)) return false; busy.add(g); return true; });
  }

  #propose(proposal) {
    const p = { id: `APR-${String(this.proposals.length + 1).padStart(3, '0')}`, state: 'waiting', createdAt: new Date(this.clock()).toISOString(), ...proposal };
    this.proposals.push(p);
    this.log('proposal', `${p.id} suggested by ${p.by}: ${p.title}`, { cve: p.cve, proposal: p.id });
    return p;
  }

  issues(cve) {
    const groups = new Map();
    for (const vuln of cve ? [this.vulns.get(cve)] : this.vulns.values()) {
      for (const i of vuln.ranked) {
        if (!i.issue) continue;
        const id = `${i.cve}~${i.diagnosis.key}`;
        const g = groups.get(id) ?? groups.set(id, { id, cve: i.cve, ...i.diagnosis, serverIds: [], tier1: 0, fixing: 0, evidence: i.run?.errorDetails?.length ? i.run.errorDetails : null }).get(id);
        g.serverIds.push(i.serverId);
        if (i.tier === 1) g.tier1++;
        if (i.fixing) g.fixing++;
      }
    }
    return [...groups.values()].map(g => ({ ...g, explanation: this.explanations.get(g.id) ?? null, proposal: this.proposals.find(p => p.issueId === g.id && p.state === 'waiting')?.id ?? null }))
      .sort((a, b) => b.tier1 - a.tier1 || b.serverIds.length - a.serverIds.length);
  }

  issue(id) {
    const found = this.issues().find(g => g.id === id);
    if (!found) throw new Error('That problem is no longer open');
    return found;
  }

  /** A fix always becomes a suggestion that waits for a person. */
  proposeFix(issueId, action, by) {
    const issue = this.issue(issueId);
    const fix = Object.hasOwn(FIXES, action) && !FIXES[action].workaround ? FIXES[action] : null;
    if (!fix) throw new Error(`Unknown fix ${action}`);
    if (issue.proposal) throw new Error(`${issue.proposal} already waits for approval`);
    const fixing = new Set(this.vulns.get(issue.cve).ranked.filter(i => i.fixing).map(i => i.serverId));
    const serverIds = issue.serverIds.filter(id => !fixing.has(id)).slice(0, 500);
    if (!serverIds.length) throw new Error('A fix is already running on these servers');
    const team = fix.who === 'automation' ? null : fix.who;
    return this.#propose({ kind: 'fix', cve: issue.cve, issueId, action, team, serverIds, by, risk: fix.risk, needsPerson: fix.risk === 'high', title: `${fix.label} on ${serverIds.length} ${serverIds.length === 1 ? 'server' : 'servers'}`, reason: `${issue.title}.${team ? ` This opens a ticket for the ${team}.` : ''} The update is tried again afterwards.` });
  }

  approve(id, person) {
    return this.#serial(async () => {
      const p = this.proposals.find(x => x.id === id);
      if (!p) throw new Error('Unknown approval');
      if (p.state !== 'waiting') throw new Error(`${id} is already ${p.state}`);
      await this.#approve(p, person);
      return p;
    });
  }

  async #approve(p, person) {
    // Things may have changed while this waited, so drop servers that no longer qualify.
    const vuln = this.vulns.get(p.cve);
    const still = { patch: i => i.status === 'pending' && !i.issue, workaround: i => i.status === 'nopatch' && !i.workaround, fix: i => i.issue && `${p.cve}~${i.diagnosis.key}` === p.issueId }[p.kind];
    const serverIds = p.serverIds.filter(id => { const i = vuln.items.get(id); return i && !i.fixing && still(i); });
    p.approvedBy = person;
    p.approvedAt = new Date(this.clock()).toISOString();
    if (!serverIds.length) { p.state = 'expired'; this.log('approval', `${p.id} no longer applies to any server`, { proposal: p.id }); return; }
    p.serverIds = serverIds;
    this.log('approval', `${p.id} approved by ${person}: ${p.title}`, { cve: p.cve, proposal: p.id });
    try {
      if (p.kind === 'patch') {
        await sources.startPatchRun(this.connectors, { serverIds, kb: p.kb, approvalId: p.id });
        if (p.overridesPilot) this.proposals.find(x => x.id === p.overridesPilot).overridden = true;
        for (const id of serverIds) Object.assign(vuln.items.get(id), { status: 'progress' });
      } else if (p.team) {
        const t = await sources.createTicket(this.connectors, { serverIds, team: p.team, summary: p.title, action: p.action, approvalId: p.id });
        this.log('ticket', `${t.id} opened for the ${p.team}`, { proposal: p.id });
      } else await sources.runRemediation(this.connectors, { serverIds, action: p.action, approvalId: p.id });
      if (p.kind !== 'patch') for (const id of serverIds) vuln.items.get(id).fixing = true;
      p.state = 'done';
    } catch (error) {
      p.state = 'error';
      this.log('error', `${p.id} could not run: ${error.message}`, { proposal: p.id });
      throw error;
    }
  }

  reject(id, person) {
    const p = this.proposals.find(x => x.id === id && x.state === 'waiting');
    if (!p) throw new Error('That approval is no longer waiting');
    p.state = 'rejected';
    this.log('approval', `${id} rejected by ${person}`, { proposal: id });
  }

  addException(cve, serverId, { reason, person, days = 30 }) {
    if (!this.vulns.get(cve)?.items.has(serverId)) throw new Error('Unknown server for this vulnerability');
    if (!EXCEPTION_REASONS.includes(reason)) throw new Error('Choose a reason from the list');
    if (!(days > 0 && days <= 90)) throw new Error('An exception lasts 1 to 90 days');
    this.exceptions.set(`${cve}|${serverId}`, { reason, person, until: new Date(this.clock() + days * DAY).toISOString() });
    this.log('exception', `${person} accepted the risk on ${this.servers.get(serverId).name} for ${days} days: ${reason}`, { cve, serverId });
  }

  summary(cve) {
    const v = this.vulns.get(cve);
    if (!v) throw new Error(`Unknown vulnerability ${cve}`);
    const counts = this.counts(cve);
    const tiers = [1, 2, 3, 4].map(tier => { const items = v.ranked.filter(i => i.tier === tier); return { tier, deadlineDays: TIERS[tier].deadlineDays, total: items.length, verified: items.filter(i => i.status === 'verified').length }; });
    const open = v.ranked.filter(i => i.status !== 'verified' && i.status !== 'exception');
    return {
      ...v.advisory, affected: v.items.size, counts, tiers,
      exposed: v.ranked.filter(i => i.exposed).length, untagged: v.ranked.filter(i => !i.criticality).length, workaroundApplied: v.ranked.filter(i => i.workaround).length,
      compromised: v.ranked.filter(i => i.compromised).map(i => i.serverId),
      overdue: open.filter(i => i.due && i.due < this.clock()).length,
      hoursSinceDetected: Math.round((this.clock() - v.detectedAt) / HOUR * 10) / 10,
    };
  }

  list(cve, { status, tier, search, offset = 0, limit = 50 } = {}) {
    const v = this.vulns.get(cve);
    if (!v) throw new Error(`Unknown vulnerability ${cve}`);
    const q = search?.trim().toLowerCase();
    const rows = v.ranked.map((i, n) => [i, n + 1]).filter(([i]) => {
      if (status ? i.status !== status : i.status === 'verified') return false;
      if (tier && i.tier !== tier) return false;
      const s = this.servers.get(i.serverId);
      return !q || [i.serverId, s.name, s.role, s.tags.Application, s.tags.Owner].some(x => x.toLowerCase().includes(q));
    });
    return { total: rows.length, rows: rows.slice(offset, offset + limit).map(([i, rank]) => this.#row(i, rank, v)) };
  }

  #row(i, rank, v) {
    const s = this.servers.get(i.serverId);
    return { rank, serverId: i.serverId, name: s.name, role: s.role, application: s.tags.Application, environment: s.tags.Environment, owner: s.tags.Owner, tier: i.tier, status: i.status, statusLabel: STATUSES[i.status], problem: i.diagnosis?.title && i.issue ? i.diagnosis.title : null, fixing: i.fixing, workaround: i.workaround, due: i.due ? new Date(i.due).toISOString() : null, reasons: reasonsFor(i, v.advisory) };
  }

  server(serverId) {
    const s = this.servers.get(serverId) ?? [...this.servers.values()].find(x => x.name === serverId);
    if (!s) throw new Error(`Unknown server ${serverId}`);
    const records = [...this.vulns.values()].filter(v => v.items.has(s.id)).map(v => {
      const i = v.items.get(s.id);
      return { cve: i.cve, title: v.advisory.title, ...this.#row(i, v.ranked.indexOf(i) + 1, v), history: i.history, patchRun: i.run, wiz: i.finding, defenderLastSeen: i.lastSeen, exception: this.exceptions.get(`${i.cve}|${s.id}`) ?? null };
    });
    return { ...s, records };
  }
}
