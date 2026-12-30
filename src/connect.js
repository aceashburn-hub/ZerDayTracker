// MCP client. Each source gets a read-only session, plus a separate write session where one is configured.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Traffic } from './core/api.js';

export const COPY = 'zerodaytracker/copy'; // tells the sample connectors which simulated world a call is about

async function open(url, token) {
  const client = new Client({ name: 'zerodaytracker', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: token ? { authorization: `Bearer ${token}` } : {} } }));
  return client;
}

export async function connectAll(config, env) {
  const links = {};
  const sources = [];
  for (const [id, { title = id, live = false, url, readTokenEnv, writeTokenEnv }] of Object.entries(config)) {
    try {
      const read = await open(url, env[readTokenEnv]);
      const { tools } = await read.listTools();
      links[id] = { read, write: writeTokenEnv && env[writeTokenEnv] ? await open(url, env[writeTokenEnv]) : null };
      sources.push({ id, title, live, tools });
    } catch (error) { throw new Error(`Could not connect to ${id} at ${url}: ${error.message}`, { cause: error }); }
  }
  /** The connection as one copy of the demo sees it, with its own record of calls. Without a copy, it talks to real sources. */
  const as = (copy, earlier) => {
    const traffic = new Traffic(sources, earlier);
    return { sources, traffic, call: caller(traffic, copy && { _meta: { [COPY]: copy } }) };
  };
  const caller = (traffic, extra) => (source, tool, args, { write = false, by = 'Tracker' } = {}) => traffic.track(source, tool, { write, by }, async () => {
    const link = links[source];
    if (!link) throw new Error(`${source} is not configured`);
    if (write && !link.write) throw new Error(`${source} has no write credential`);
    const result = await (write ? link.write : link.read).callTool({ name: tool, arguments: args, ...extra });
    const text = result.content?.find(c => c.type === 'text')?.text ?? '';
    if (result.isError) throw new Error(text || `${source}.${tool} failed`);
    return result.structuredContent ?? JSON.parse(text);
  });
  const close = () => Promise.all(Object.values(links).flatMap(l => [l.read.close(), l.write?.close()]));
  return { as, close };
}
