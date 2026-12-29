// Turns connector answers into the tracker's own records.
// To plug in a vendor's real MCP server, change its address in connectors.json and map its tools and fields here.

async function all(connectors, name, tool, key, args = {}) {
  const rows = [];
  let cursor;
  do {
    const page = await connectors.call(name, tool, { ...args, ...(cursor && { cursor }) });
    if (!Array.isArray(page[key])) throw new Error(`${name}.${tool} did not return "${key}"`);
    rows.push(...page[key]);
    cursor = page.nextCursor;
  } while (cursor);
  return rows;
}

export const readServers = c => all(c, 'azure', 'list_servers', 'servers');
export const readRuns = (c, kbs) => all(c, 'azure', 'list_patch_runs', 'runs', { kbs });
export const readRemediations = c => all(c, 'azure', 'list_remediations', 'remediations');
export const readDevices = (c, cve) => all(c, 'defender', 'list_vulnerable_devices', 'devices', { cve });
export const readFindings = (c, cve) => all(c, 'wiz', 'list_findings', 'findings', { cve });
export const readSignals = (c, cve) => all(c, 'siem', 'search_exploit_signals', 'events', { cve });
export const readTickets = c => all(c, 'ticketing', 'list_tickets', 'tickets');
export const readAdvisories = async c => (await c.call('intel', 'list_advisories', {})).advisories;

// These three calls are the only ones that change anything. Only an approved proposal reaches them.
export const startPatchRun = (c, args) => c.call('azure', 'start_patch_run', args, { write: true });
export const runRemediation = (c, args) => c.call('azure', 'run_remediation', args, { write: true });
export const createTicket = (c, args) => c.call('ticketing', 'create_ticket', args, { write: true });
