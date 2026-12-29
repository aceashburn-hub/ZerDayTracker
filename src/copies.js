// Gives each visitor their own copy of the simulation, so nobody else's clicks change what they see.
// Visitors who only look around share the opening state. A copy is made the first time someone changes something.
import { randomBytes, randomInt } from 'node:crypto';
import { Api } from './core/api.js';
import { Tracker } from './core/tracker.js';

const LETTERS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // no 0/O or 1/I/L
const REPLAY = 14 * 86400000; // a copy stops here, so none grows without end
const fail = (status, message) => Object.assign(new Error(message), { status });

export class Copies {
  /** limit: how many copies fit in memory. keep: how long an unused copy is safe when space runs out. */
  constructor({ connection, simulator, limit = 15, keep = 10 * 60000 }) {
    Object.assign(this, { connection, simulator, limit, keep });
    this.byId = new Map();
    this.moving = Promise.resolve();
    this.waiting = 0;
  }

  async start({ prime }) {
    this.alert = await this.#make('alert', null);
    await this.alert.api.tracker.refresh();
    this.opening = await this.#make('opening', this.alert);
    if (prime) await this.opening.api.prime();
  }

  get(id) { return this.byId.get(id); }

  /** The copy with this code, for Claude to read. */
  find(code) {
    if (!code) return this.opening;
    const copy = [...this.byId.values()].find(c => c.code === String(code).toUpperCase());
    if (!copy) throw new Error('No copy has that code. It may have ended. Open the Connections tab on the dashboard for the current code.');
    copy.used = Date.now();
    return copy;
  }

  async #make(id, from, code = null) {
    const copy = { id, code, used: Date.now(), pending: 0, queue: Promise.resolve() };
    const clock = () => copy.now;
    copy.now = Date.parse(await this.simulator.copy(from?.id, id));
    copy.connection = this.connection.as(id, from?.connection.traffic);
    const own = { connectors: copy.connection, clock };
    copy.api = new Api({
      tracker: from ? from.api.tracker.fork(own) : new Tracker(own), connection: copy.connection, code,
      simulator: {
        advance: async minutes => {
          if (copy.now - this.alert.now >= REPLAY) throw new Error('The replay ends here. Choose "Restart at the alert" to run it again');
          copy.now = Date.parse(await this.simulator.advance(id, minutes));
        },
        reset: async () => {
          copy.now = Date.parse(await this.simulator.copy('alert', id));
          copy.api.tracker = this.alert.api.tracker.fork(own);
        },
      },
    });
    Object.defineProperty(copy, 'tracker', { get: () => copy.api.tracker });
    return copy;
  }

  async create() {
    let old = null;
    if (this.byId.size >= this.limit) {
      const idle = [...this.byId.values()].filter(c => !c.pending && Date.now() - c.used > this.keep).sort((a, b) => a.used - b.used)[0];
      if (!idle) throw fail(503, 'Many people are using the demo right now. Please try again in a few minutes');
      this.byId.delete(idle.id);
      old = idle.id;
    }
    const id = randomBytes(18).toString('hex');
    this.byId.set(id, { id, used: Date.now(), pending: 1 }); // hold the place while the copy is made
    try {
      if (old) await this.simulator.drop(old);
      const copy = await this.#make(id, this.opening, Array.from({ length: 6 }, () => LETTERS[randomInt(LETTERS.length)]).join(''));
      this.byId.set(id, copy);
      return copy;
    } catch (error) { this.byId.delete(id); throw error; }
  }

  /** Changes to one copy run in order. Clock moves are the heavy work, so they also take turns across all copies. */
  async change(copy, method, args) {
    if (copy.pending >= 5) throw fail(429, 'Still working on your last clicks');
    if (method === 'simulate' && this.waiting >= this.limit * 2) throw fail(503, 'The demo is busy. Please try again shortly');
    copy.pending++;
    copy.used = Date.now();
    const run = () => copy.api[method](args);
    const result = copy.queue.then(method === 'simulate' ? () => this.#turn(run) : run);
    copy.queue = result.catch(() => {});
    try { return await result; } finally { copy.pending--; copy.used = Date.now(); }
  }

  #turn(run) {
    this.waiting++;
    const result = this.moving.then(run).finally(() => { this.waiting--; });
    this.moving = result.catch(() => {});
    return result;
  }
}
