// Key checks for the MCP addresses.
import { timingSafeEqual } from 'node:crypto';

export const same = (a, b) => { const [x, y] = [Buffer.from(a ?? ''), Buffer.from(b ?? '')]; return y.length > 0 && x.length === y.length && timingSafeEqual(x, y); };
export const bearer = req => req.headers.authorization?.replace(/^Bearer /i, '');
