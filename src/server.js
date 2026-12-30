// The tracker: connects to the MCP servers, keeps the records fresh, and serves the dashboard and the public MCP addresses.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { bearer, same } from './auth.js';
import { connectAll } from './connect.js';
import { Copies } from './copies.js';
import { Api, CHANGES, METHODS } from './core/api.js';
import { Tracker } from './core/tracker.js';
import { isLocal, readJson } from './http.js';
import { answer, publicTools, toolServer, trackerServer } from './mcp.js';

const WEB = path.resolve(import.meta.dirname, '..', 'web');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const HEADERS = {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

/**
 * publicHost: the host name when the tracker is on the internet. It then needs an MCP key.
 * The dashboard has no sign-in, so a public tracker may only use simulated data.
 * simulator: {copy(from, id), advance(id, minutes), drop(id)} for simulated worlds, or null for real sources.
 * Each visitor changes their own copy of the simulation. Real sources have one shared state.
 */
export async function startTracker({ port, config, tokens, simulator = null, publicHost = null, mcpKey, prime = true, copyLimit }) {
  if (publicHost && !simulator) throw new Error('The dashboard has no sign-in, so a public tracker can only run on simulated data');
  if (publicHost && !mcpKey) throw new Error('A public tracker needs MCP_KEY');
  const connection = await connectAll(config, tokens);
  const address = publicHost ? `https://${publicHost}` : `http://127.0.0.1:${port}`;
  const cookie = (value, age) => ({ 'set-cookie': `copy=${value}; Path=/; HttpOnly; SameSite=Lax${publicHost ? '; Secure' : ''}${age}` });

  let copies = null;
  let shared = null;
  if (simulator) {
    copies = new Copies({ connection, simulator, limit: copyLimit });
    await copies.start({ prime });
  } else {
    const own = connection.as(null);
    const tracker = new Tracker({ connectors: own, clock: Date.now });
    await tracker.refresh();
    shared = { tracker, connection: own, api: new Api({ tracker, connection: own }) };
  }
  const { sources } = (copies?.opening ?? shared).connection;
  const tools = publicTools(sources, code => (copies ? copies.find(code) : shared), { copies: !!copies });
  const timer = shared && setInterval(() => shared.tracker.refresh(), 5 * 60000);

  /** Run one dashboard request on the visitor's own copy, or on the opening state if they have changed nothing yet. */
  const operate = async (req, method, args) => {
    if (shared) return { body: await shared.api[method](args) };
    const id = req.headers.cookie?.match(/(?:^|;\s*)copy=(\w+)/)?.[1];
    const mine = id && copies.get(id);
    if (id && !mine?.api) {
      // The server restarted, or the copy made room for someone else's.
      const message = 'Your copy of the demo has ended, so this is the opening state again';
      if (CHANGES.has(method) && method !== 'reset') throw Object.assign(new Error(message), { status: 409, headers: cookie('', '; Max-Age=0') });
      if (method === 'state') return { body: { ...await copies.opening.api.state(args), notice: message }, headers: cookie('', '; Max-Age=0') };
    }
    if (mine?.api && method !== 'state') mine.used = Date.now(); // the page asks for state by itself, so that does not count as use
    if (!CHANGES.has(method)) return { body: await (mine?.api ? mine : copies.opening).api[method](args) };
    const copy = mine?.api ? mine : await copies.create();
    return { body: await copies.change(copy, method, args).catch(error => { throw Object.assign(error, { headers: cookie(copy.id, '') }); }), headers: cookie(copy.id, '') };
  };

  const app = http.createServer(async (req, res) => {
    const send = (code, body, headers = {}) => res.writeHead(code, { ...HEADERS, 'content-type': 'application/json', ...headers }).end(JSON.stringify(body));
    try {
      const { pathname } = new URL(req.url, 'http://localhost');
      if (pathname === '/healthz') return send(200, { ok: true });
      // Refuse other host names, so a website cannot reach this server through the visitor's browser.
      if (!isLocal(req) && req.headers.host !== publicHost) return send(403, { error: 'Unknown host' });

      const source = pathname === '/mcp' ? null : pathname.match(/^\/(\w+)\/mcp$/)?.[1];
      if (source !== undefined) {
        if (!same(bearer(req), mcpKey)) return send(401, { error: 'Send the MCP key as "Authorization: Bearer <key>"' }, { 'www-authenticate': 'Bearer' });
        if (source !== null && !Object.hasOwn(tools.bySource, source)) return send(404, { error: 'Not found' });
        if (req.method !== 'POST') return send(405, { error: 'Use POST' }, { allow: 'POST' });
        return await answer(req, res, await readJson(req), source === null ? trackerServer(tools.all) : toolServer(`zerodaytracker-${source}`, tools.bySource[source]));
      }

      if (pathname.startsWith('/api/')) {
        // The custom header stops other websites from sending requests with the visitor's browser.
        if (req.method !== 'POST' || req.headers['x-tracker'] !== '1') return send(403, { error: 'Not allowed' });
        const method = pathname.slice(5);
        if (!METHODS.includes(method)) return send(404, { error: 'Not found' });
        const args = await readJson(req);
        try { const { body, headers } = await operate(req, method, args); return send(200, body, headers); } catch (error) { return send(error.status ?? 400, { error: error.message }, error.headers); }
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, { error: 'Use GET' });
      const file = path.resolve(WEB, `.${pathname === '/' ? '/index.html' : pathname}`);
      if (!file.startsWith(WEB + path.sep) || !TYPES[path.extname(file)]) return send(404, { error: 'Not found' });
      res.writeHead(200, { ...HEADERS, 'content-type': TYPES[path.extname(file)] }).end(await readFile(file));
    } catch (error) {
      if (res.headersSent) return;
      if (error.code === 'ENOENT') return send(404, { error: 'Not found' });
      if (!error.status) console.error(error);
      send(error.status ?? 500, { error: error.status ? error.message : 'Something went wrong' });
    }
  });
  await new Promise((resolve, reject) => { app.once('error', reject); app.listen(port, publicHost ? '0.0.0.0' : '127.0.0.1', resolve); });
  return { app, address, copies, close: async () => { clearInterval(timer); await new Promise(r => { app.close(r); app.closeAllConnections(); }); await connection.close(); } };
}
