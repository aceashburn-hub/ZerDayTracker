// The tracker: connects to the MCP servers, keeps the records fresh, and serves the dashboard and the public MCP addresses.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { bearer, same, SignIn } from './auth.js';
import { connectAll } from './connect.js';
import { Api, METHODS } from './core/api.js';
import { Tracker } from './core/tracker.js';
import { isLocal, readJson } from './http.js';
import { answer, publicTools, toolServer, trackerServer } from './mcp.js';

const WEB = path.resolve(import.meta.dirname, '..', 'web');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const OPEN_FILES = ['login.html', 'login.js', 'style.css'].map(f => path.join(WEB, f));
const HEADERS = {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

/**
 * publicHost: the host name when the tracker is on the internet. It then needs a dashboard password and an MCP key.
 * simulator: {advance(minutes), reset()} returning the new simulated time, or null for real sources.
 */
export async function startTracker({ port, config, tokens, simulator = null, publicHost = null, password = null, mcpKey, prime = true }) {
  if (publicHost && (!password || !mcpKey)) throw new Error('A public tracker needs DASHBOARD_PASSWORD and MCP_KEY');
  let now = simulator ? Date.parse(await simulator.reset()) : null;
  const connection = await connectAll(config, tokens);
  const signIn = new SignIn(password);
  const address = publicHost ? `https://${publicHost}` : `http://127.0.0.1:${port}`;

  let api, tools;
  const build = async () => {
    const tracker = new Tracker({ connectors: connection, clock: () => now ?? Date.now() });
    await tracker.refresh();
    const move = simulator && { advance: async minutes => { now = Date.parse(await simulator.advance(minutes)); }, reset: async () => { now = Date.parse(await simulator.reset()); await build(); } };
    api = new Api({ tracker, connection, simulator: move, address, hosted: !!publicHost });
    tools = publicTools(tracker, connection);
  };
  await build();
  if (simulator && prime) await api.prime();
  const timer = simulator ? null : setInterval(() => api.tracker.refresh(), 5 * 60000);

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
        return await answer(req, res, await readJson(req), source === null ? trackerServer(tools.all) : toolServer(`zerdaytracker-${source}`, tools.bySource[source]));
      }

      if (pathname.startsWith('/api/')) {
        // The custom header stops other websites from sending requests with the visitor's browser.
        if (req.method !== 'POST' || req.headers['x-tracker'] !== '1') return send(403, { error: 'Not allowed' });
        const method = pathname.slice(5);
        if (method === 'signin') return send(200, {}, { 'set-cookie': signIn.open((await readJson(req)).password, { secure: !!publicHost }) });
        if (!signIn.allowed(req)) return send(401, { error: 'Sign in again' });
        if (!METHODS.includes(method)) return send(404, { error: 'Not found' });
        const args = await readJson(req);
        try { return send(200, await api[method](args)); } catch (error) { return send(400, { error: error.message }); }
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, { error: 'Use GET' });
      const file = path.resolve(WEB, `.${pathname === '/' ? '/index.html' : pathname}`);
      if (!file.startsWith(WEB + path.sep) || !TYPES[path.extname(file)]) return send(404, { error: 'Not found' });
      if (!signIn.allowed(req) && !OPEN_FILES.includes(file)) return res.writeHead(303, { ...HEADERS, location: '/login.html' }).end();
      res.writeHead(200, { ...HEADERS, 'content-type': TYPES[path.extname(file)] }).end(await readFile(file));
    } catch (error) {
      if (res.headersSent) return;
      if (error.code === 'ENOENT') return send(404, { error: 'Not found' });
      if (!error.status) console.error(error);
      send(error.status ?? 500, { error: error.status ? error.message : 'Something went wrong' });
    }
  });
  await new Promise((resolve, reject) => { app.once('error', reject); app.listen(port, publicHost ? '0.0.0.0' : '127.0.0.1', resolve); });
  return { app, address, get api() { return api; }, close: async () => { clearInterval(timer); await new Promise(r => { app.close(r); app.closeAllConnections(); }); await connection.close(); } };
}
