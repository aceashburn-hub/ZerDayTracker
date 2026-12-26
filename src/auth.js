// Sign-in for the dashboard, and key checks for the MCP addresses.
import { createHmac, timingSafeEqual } from 'node:crypto';

export const same = (a, b) => { const [x, y] = [Buffer.from(a ?? ''), Buffer.from(b ?? '')]; return y.length > 0 && x.length === y.length && timingSafeEqual(x, y); };
export const bearer = req => req.headers.authorization?.replace(/^Bearer /i, '');

const HOURS = 12;
const MAX_FAILURES = 10; // per minute, for everyone together

export class SignIn {
  constructor(password) { this.password = password; this.failures = []; }
  #sign(until) { return createHmac('sha256', `session:${this.password}`).update(until).digest('hex'); }
  allowed(req) {
    if (!this.password) return true;
    const [until, signature] = (/(?:^|; )session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '').split('.');
    return Number(until) > Date.now() && same(signature, this.#sign(until));
  }
  /** Returns the cookie for a correct password. */
  open(password, { secure }) {
    this.failures = this.failures.filter(t => t > Date.now() - 60000);
    if (this.failures.length >= MAX_FAILURES) throw Object.assign(new Error('Too many attempts. Wait a minute.'), { status: 429 });
    if (!same(password, this.password)) { this.failures.push(Date.now()); throw Object.assign(new Error('That password is not right.'), { status: 401 }); }
    const until = String(Date.now() + HOURS * 3600000);
    return `session=${until}.${this.#sign(until)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${HOURS * 3600}${secure ? '; Secure' : ''}`;
  }
}
