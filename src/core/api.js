// The operations the dashboard can call over HTTP.
import { EXCEPTION_REASONS, FIXES, STATUSES } from './rules.js';
import { savedExplanation } from './saved.js';

const PERSON = 'Demo user';

export class Api {
  /** simulator: {advance, reset} or null. code: the code of a visitor's own copy, if they have one. */
  constructor({ tracker, connection, simulator = null, code = null }) {
    Object.assign(this, { tracker, connection, simulator, code });
  }

  async state({ cve } = {}) {
    const t = this.tracker;
    const ids = [...t.vulns.keys()];
    if (!ids.length) return { loading: true, errors: t.errors };
    const chosen = t.vulns.has(cve) ? cve : ids[0];
    return {
      now: new Date(t.clock()).toISOString(), lastRefresh: t.lastRefresh && new Date(t.lastRefresh).toISOString(), errors: t.errors,
      vulnerabilities: ids.map(id => { const s = t.summary(id); return { cve: id, title: s.title, cvss: s.cvss, affected: s.affected, verified: s.counts.verified }; }),
      summary: t.summary(chosen), timeline: t.vulns.get(chosen).timeline, issues: t.issues(chosen).map(({ serverIds, ...g }) => ({ ...g, saved: !!savedExplanation(g), servers: serverIds.length, sample: serverIds.slice(0, 3).map(id => t.servers.get(id).name) })),
      proposals: t.proposals.filter(p => p.state === 'waiting').map(({ serverIds, ...p }) => ({ ...p, servers: serverIds.length })),
      issueCount: t.issues().length, breached: t.summary(chosen).compromised.map(id => ({ id, name: t.servers.get(id).name })),
      statuses: STATUSES, fixes: FIXES, exceptionReasons: EXCEPTION_REASONS, autoApprove: t.autoApprove, simulated: !!this.simulator,
    };
  }
  async servers({ cve, ...filter }) { return this.tracker.list(cve, { ...filter, limit: Math.min(filter.limit ?? 50, 200) }); }
  async server({ serverId }) { return this.tracker.server(serverId); }
  async approve({ id }) { const p = await this.tracker.approve(id, PERSON); return { state: p.state }; }
  async reject({ id }) { this.tracker.reject(id, PERSON); return {}; }
  async setAutoApprove({ on }) { this.tracker.autoApprove = on === true; this.tracker.log('setting', `Demo auto-approval turned ${on === true ? 'on' : 'off'}`); return {}; }
  async proposeFix({ issueId, fix }) { return { id: this.tracker.proposeFix(issueId, fix, PERSON).id }; }
  async addException({ cve, serverId, reason, days }) { this.tracker.addException(cve, serverId, { reason, days, person: PERSON }); await this.tracker.refresh(); return {}; }
  async audit({ limit = 100 } = {}) { return { entries: this.tracker.audit.slice(-Math.min(limit, 500)).reverse(), tickets: this.tracker.tickets.slice(-50).reverse() }; }
  async connections() { return { code: this.code, servers: this.connection.traffic.status(), calls: this.connection.traffic.recent(), clientCalls: this.simulator && !this.code ? [] : this.connection.traffic.recent(this.connection.traffic.clientCalls) }; }

  async simulate({ minutes }) {
    if (!this.simulator) throw new Error('This tracker is not running on simulated data');
    if (!Number.isInteger(minutes) || minutes < 5 || minutes > 60) throw new Error('Move the clock by 5 to 60 minutes');
    for (let left = minutes; left > 0; left -= 30) { await this.simulator.advance(Math.min(30, left)); await this.tracker.refresh(); }
    return {};
  }
  async reset() {
    if (!this.simulator) throw new Error('This tracker is not running on simulated data');
    await this.simulator.reset();
    return {};
  }

  /** Open the demo partway through a real event, so there is something to see. */
  async prime() {
    this.tracker.autoApprove = true;
    await this.tracker.refresh();
    for (const minutes of [60, 60, 30]) await this.simulate({ minutes });
    this.tracker.autoApprove = false;
    // Stop where the next wave waits for a person.
    const [first] = this.tracker.vulns.keys();
    for (let i = 0; i < 4 && !this.tracker.proposals.some(p => p.cve === first && p.state === 'waiting'); i++) await this.simulate({ minutes: 30 });
  }

  /** Show the explanation Claude wrote in advance for this error. */
  async explain({ issueId }) {
    const answer = savedExplanation(this.tracker.issue(issueId));
    if (!answer) throw new Error('There is no saved explanation for this problem');
    this.tracker.explanations.set(issueId, answer);
    this.tracker.log('claude', `Opened Claude's saved explanation: ${answer.cause}`, { issueId });
    return answer;
  }

  /** The one real source. A failure here never stops the demo. */
  async threats() { return this.connection.call('cisa', 'list_known_exploited', { limit: 5 }); }
}
export const METHODS = ['state', 'servers', 'server', 'approve', 'reject', 'setAutoApprove', 'proposeFix', 'addException', 'audit', 'connections', 'simulate', 'reset', 'explain', 'threats'];
/** These change the simulation, so a visitor gets their own copy the first time they use one. */
export const CHANGES = new Set(['approve', 'reject', 'setAutoApprove', 'proposeFix', 'addException', 'simulate', 'reset', 'explain']);

/** Remembers recent connector calls so the dashboard can show them. */
export class Traffic {
  constructor(sources, earlier) {
    Object.assign(this, { sources, calls: [...earlier?.calls ?? []], clientCalls: [] });
    this.counts = Object.fromEntries(sources.map(({ id }) => [id, { calls: 0, failed: 0, ...earlier?.counts[id] }]));
  }
  async track(server, tool, { write, by }, run) {
    const started = performance.now();
    const entry = { server, tool, write, by, at: Date.now() };
    this.counts[server] ??= { calls: 0, failed: 0 };
    try {
      const result = await run();
      entry.rows = Object.values(result).find(Array.isArray)?.length ?? null;
      return result;
    } catch (error) { entry.error = error.message; this.counts[server].failed++; throw error; } finally {
      entry.ms = Math.round(performance.now() - started);
      this.counts[server].calls++;
      const list = by === 'Tracker' ? this.calls : this.clientCalls;
      list.push(entry);
      if (list.length > 100) list.shift();
    }
  }
  status() { return this.sources.map(({ id, title, live, tools }) => ({ id, title, live, tools: tools.map(t => t.name), ...this.counts[id] })); }
  recent(list = this.calls) { return list.slice(-20).reverse(); }
}
