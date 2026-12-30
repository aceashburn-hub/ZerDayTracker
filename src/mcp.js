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
export function toolServer(name, tools, { instructions, structured = false } = {}) {
  const server = new Server({ name, version: '1.0.0' }, { capabilities: { tools: {} }, instructions });
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: tools.map(({ run, readOnly = true, ...t }) => ({ ...t, annotations: { readOnlyHint: readOnly } })) }));
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    try {
      const tool = tools.find(t => t.name === params.name);
      if (!tool) throw new Error(`Unknown tool ${params.name}`);
      const result = await tool.run(params.arguments ?? {}, params._meta);
      // The tracker reads thousands of rows at a time, so its own sources skip the second copy as text.
      return structured ? { content: [], structuredContent: result } : { content: [{ type: 'text', text: JSON.stringify(result) }] };
    } catch (error) { return { isError: true, content: [{ type: 'text', text: error.message }] }; }
  });
  return server;
}

const CODE = { type: 'string', description: 'The code of one dashboard visitor\'s copy, such as K7QF2M, shown on its Connections tab. Leave it out to read the opening state.' };
const withCode = schema => ({ ...schema, properties: { ...schema.properties, copy: CODE } });

/**
 * The tools for the public addresses. They use the tracker's records and its read-only connections.
 * find(code) returns the copy of the demo to read: {tracker, connection, code}.
 */
export function publicTools(sources, find, { copies }) {
  // Chats show server names, so swap IDs for names on the way out.
  const named = (tracker, value) => JSON.parse(JSON.stringify(value).replace(/\bsrv-\d{5}\b/g, id => tracker.servers.get(id)?.name ?? id));
  const open = schema => (copies ? withCode(schema) : schema);
  const about = (tracker, code) => (copies ? { simulated: true, note: 'Real vulnerabilities on simulated servers. Attacks, scans and patch results are simulated.', reading: code ? `Copy ${code}` : 'The opening state, not any visitor\'s dashboard', demoTime: new Date(tracker.clock()).toISOString() } : { simulated: false });
  const lookups = LOOKUPS.map(t => ({ ...t, inputSchema: open(t.inputSchema), run: ({ copy, ...args }) => {
    const { tracker, connection, code } = find(copy);
    return connection.traffic.track('tracker', t.name, { write: false, by: 'MCP client' }, async () => {
      validate(t.inputSchema, args);
      return named(tracker, { ...about(tracker, code), ...t.run(tracker, args) });
    });
  } }));
  const bySource = Object.fromEntries(sources.map(({ id, live, tools }) => [id, tools.filter(t => t.annotations?.readOnlyHint).map(t => ({
    name: t.name, description: `${live ? '' : 'Simulated. '}${t.description}`, inputSchema: live ? t.inputSchema : open(t.inputSchema),
    run: async ({ copy, ...args }) => {
      const { tracker, connection, code } = find(live ? undefined : copy);
      const limit = t.inputSchema.properties?.limit && { limit: Math.min(Number.isInteger(args.limit) ? args.limit : 20, MAX_ROWS) };
      return named(tracker, { ...(live ? { simulated: false } : about(tracker, code)), ...await connection.call(id, t.name, { ...args, ...limit }, { by: 'MCP client' }) });
    },
  }))]));
  const joined = Object.entries(bySource).flatMap(([id, tools]) => tools.map(t => ({ ...t, name: `${id}_${t.name}` })));
  return { bySource, all: [...lookups, ...joined] };
}

export const trackerServer = tools => toolServer('zerodaytracker', tools, { instructions: INSTRUCTIONS });
