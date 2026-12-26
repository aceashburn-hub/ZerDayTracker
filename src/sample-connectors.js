// Serves each source as its own MCP server, one address each. All are simulated except CISA's public list.
import http from 'node:http';
import { World } from './sim/world.js';
import { CONNECTORS, runTool } from './sim/tools.js';
import { bearer, same } from './auth.js';
import { cisa } from './cisa.js';
import { answer, toolServer } from './mcp.js';
import { isLocal, readJson } from './http.js';

export function startConnectors({ port, readToken, writeToken, fetcher }) {
  if (!readToken || !writeToken) throw new Error('The sample connectors need a read token and a write token');
  const world = new World();
  const connectors = { ...CONNECTORS, cisa: cisa(fetcher) };

  const app = http.createServer(async (req, res) => {
    const send = (code, body) => { res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(body)); };
    try {
      if (!isLocal(req)) return send(403, { error: 'Local requests only' });
      const canWrite = same(bearer(req), writeToken);
      if (!canWrite && !same(bearer(req), readToken)) return send(401, { error: 'Unknown credential' });
      const path = new URL(req.url, 'http://localhost').pathname;
      if (req.method !== 'POST') return send(405, { error: 'Use POST' });
      const body = await readJson(req);
      // These two move the simulated clock. They are demo scaffolding, not part of any connector.
      if (path === '/simulator/advance') return body.minutes >= 0 && body.minutes <= 1440 ? send(200, { now: world.advance(body.minutes) }) : send(400, { error: 'Invalid minutes' });
      if (path === '/simulator/reset') { world.reset(); return send(200, { now: world.now() }); }
      const id = path.match(/^\/(\w+)\/mcp$/)?.[1];
      if (!id || !Object.hasOwn(connectors, id)) return send(404, { error: 'Not found' });
      const tools = connectors[id].tools.filter(t => t.readOnly || canWrite).map(t => ({ ...t, run: args => runTool(connectors, world, id, t.name, args, { canWrite }) }));
      await answer(req, res, body, toolServer(`sample-${id}`, tools));
    } catch (error) { if (!res.headersSent) send(error.status ?? 500, { error: error.message }); }
  });
  return new Promise((resolve, reject) => { app.once('error', reject); app.listen(port, '127.0.0.1', () => resolve(app)); });
}
