// The one real source in the demo: CISA's public list of vulnerabilities that attackers are known to use.
import { LIMIT, paged } from './sim/tools.js';

const FEED = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
const KEEP = 6 * 3600000;
let cache = null;

async function load(fetcher) {
  if (cache && Date.now() - cache.at < KEEP) return cache;
  const response = await fetcher(FEED, { signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`CISA's list answered ${response.status}`);
  const { catalogVersion, vulnerabilities } = await response.json();
  cache = { at: Date.now(), catalogVersion, rows: vulnerabilities.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded)) };
  return cache;
}

const str = { type: 'string' };
export const cisa = (fetcher = fetch) => ({
  title: 'CISA known exploited list', live: true,
  tools: [
    { name: 'list_known_exploited', readOnly: true, description: 'REAL public data from CISA: vulnerabilities that attackers are known to use, newest first. The demo places some of these on simulated servers, but the list says nothing about those servers.',
      inputSchema: { type: 'object', additionalProperties: false, properties: { vendor: { ...str, description: 'Vendor name, Microsoft if not given' }, product: { ...str, description: 'Part of a product name, such as Windows or SQL Server' }, cursor: str, limit: LIMIT } },
      run: async (_, { vendor = 'Microsoft', product = '', ...page }) => {
        const { at, catalogVersion, rows } = await load(fetcher);
        const found = rows.filter(v => v.vendorProject.toLowerCase() === vendor.toLowerCase() && v.product.toLowerCase().includes(product.toLowerCase()));
        return { catalogVersion, fetchedAt: new Date(at).toISOString(), source: FEED, ...paged('vulnerabilities', found.map(v => ({ cve: v.cveID, product: v.product, name: v.vulnerabilityName, added: v.dateAdded, due: v.dueDate, ransomware: v.knownRansomwareCampaignUse === 'Known', description: v.shortDescription })), page) };
      } },
  ],
});
