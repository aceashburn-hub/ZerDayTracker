// Starts the sample MCP servers and the tracker. The two talk to each other over MCP, with new credentials each time.
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { startConnectors } from './sample-connectors.js';
import { startTracker } from './server.js';

const secret = () => randomBytes(24).toString('hex');

export async function startDemo({ port = 4000, connectorPort = 4100, publicHost = null, mcpKey = secret(), fetcher, prime, copyLimit } = {}) {
  const tokens = { SAMPLE_READ_TOKEN: secret(), SAMPLE_WRITE_TOKEN: secret() };
  const connectors = await startConnectors({ port: connectorPort, readToken: tokens.SAMPLE_READ_TOKEN, writeToken: tokens.SAMPLE_WRITE_TOKEN, fetcher });
  const base = `http://127.0.0.1:${connectors.address().port}`;
  const config = JSON.parse(readFileSync(new URL('../connectors.json', import.meta.url), 'utf8').replaceAll('http://127.0.0.1:4100', base));
  const simulate = async (action, body = {}) => {
    const response = await fetch(`${base}/simulator/${action}`, { method: 'POST', headers: { authorization: `Bearer ${tokens.SAMPLE_WRITE_TOKEN}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!response.ok) throw new Error(`The simulator answered ${response.status}`);
    return (await response.json()).now;
  };
  const tracker = await startTracker({ port, config, tokens, publicHost, mcpKey, prime, copyLimit, simulator: { copy: (from, copy) => simulate('copy', { from, copy }), advance: (copy, minutes) => simulate('advance', { copy, minutes }), drop: copy => simulate('drop', { copy }) } });
  return { tracker, mcpKey, close: async () => { await tracker.close(); await new Promise(r => { connectors.close(r); connectors.closeAllConnections(); }); } };
}

if (process.argv[1] === import.meta.filename) {
  const { PORT, PUBLIC_HOST, RENDER_EXTERNAL_HOSTNAME, MCP_KEY } = process.env;
  const publicHost = PUBLIC_HOST || RENDER_EXTERNAL_HOSTNAME || null;
  const { tracker, mcpKey } = await startDemo({ port: Number(PORT ?? 4000), publicHost, ...((MCP_KEY || publicHost) && { mcpKey: MCP_KEY || null }) }).catch(error => { console.error(error.message); process.exit(1); });
  console.log(`Dashboard: ${tracker.address}\nMCP address: ${tracker.address}/mcp${publicHost ? '' : `\nMCP key for this run: ${mcpKey}`}`);
}
