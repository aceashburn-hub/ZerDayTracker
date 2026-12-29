// The public MCP addresses: /mcp joins everything for the Claude app, and /<source>/mcp shows one source on its own. All read-only.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { INSTRUCTIONS, LOOKUPS } from './core/assistant.js';
import { validate } from './sim/tools.js';

const MAX_ROWS = 50; // keeps an answer small enough for a chat

export async function answer(req, res, body, server) {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
}

/** tools: [{name, description, inputSchema, readOnly, run(args)}] */
export function toolServer(name, tools, { instructions } = {}) {
  const server = new Server({ name, version: '1.0.0' }, { capabilities: { tools: {} }, instructions });
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: tools.map(({ run, readOnly = true, ...t }) => ({ ...t, annotations: { readOnlyHint: readOnly } })) }));
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    try {
      const tool = tools.find(t => t.name === params.name);
      if (!tool) throw new Error(`Unknown tool ${params.name}`);
      return { content: [{ type: 'text', text: JSON.stringify(await tool.run(params.arguments ?? {})) }] };
    } catch (error) { return { isError: true, content: [{ type: 'text', text: error.message }] }; }
  });
  return server;
}

/** The tools for the public addresses. They use the tracker's records and its read-only connections. */
export function publicTools(tracker, connection) {
  // Chats show server names, so swap IDs for names on the way out.
  const named = value => JSON.parse(JSON.stringify(value).replace(/\bsrv-\d{5}\b/g, id => tracker.servers.get(id)?.name ?? id));
  const lookups = LOOKUPS.map(t => ({ ...t, run: args => connection.traffic.track('tracker', t.name, { write: false, by: 'MCP client' }, async () => {
    validate(t.inputSchema, args);
    return named({ simulated: true, note: 'Real vulnerabilities on simulated servers. Attacks, scans and patch results are simulated.', demoTime: new Date(tracker.clock()).toISOString(), ...t.run(tracker, args) });
  }) }));
  const bySource = Object.fromEntries(connection.sources.map(({ id, live, tools }) => [id, tools.filter(t => t.annotations?.readOnlyHint).map(t => ({
    name: t.name, description: `${live ? '' : 'Simulated. '}${t.description}`, inputSchema: t.inputSchema,
    run: async args => {
      const limit = t.inputSchema.properties?.limit && { limit: Math.min(Number.isInteger(args.limit) ? args.limit : 20, MAX_ROWS) };
      return named({ simulated: !live, ...await connection.call(id, t.name, { ...args, ...limit }, { by: 'MCP client' }) });
    },
  }))]));
  const joined = Object.entries(bySource).flatMap(([id, tools]) => tools.map(t => ({ ...t, name: `${id}_${t.name}` })));
  return { bySource, all: [...lookups, ...joined] };
}

export const trackerServer = tools => toolServer('zerdaytracker', tools, { instructions: INSTRUCTIONS });
