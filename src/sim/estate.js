// Builds the simulated server estate. Everything here is invented and seeded, so every run is the same.

export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const REGIONS = [['westeurope', 'weu'], ['eastus', 'eus'], ['uksouth', 'uks']];
const APPS = ['Payments', 'Claims', 'Customer portal', 'Orders', 'HR', 'Reporting', 'Partner API', 'Documents'];

// Faults that make a patch fail, and the share of servers that have each one.
const FAULTS = [
  ['wsus', 0.03], ['wu_service', 0.022], ['disk', 0.014], ['window', 0.012], ['agent', 0.012],
  ['extension', 0.01], ['app_control', 0.014], ['stale_copy', 0.006], ['no_reboot', 0.02],
];
const SQL_FAULTS = [['mo_updates', 0.09], ['ag_primary', 0.05]];

function pick(random, weighted) {
  let r = random();
  for (const [value, share] of weighted) { if (r < share) return value; r -= share; }
  return null;
}

export function buildEstate({ size = 3000, seed = 7 } = {}) {
  const random = rng(seed);
  const servers = [];
  for (let i = 0; i < size; i++) {
    const sql = random() < 0.2;
    const [region, short] = REGIONS[Math.floor(random() * 3)];
    const app = APPS[Math.floor(random() * APPS.length)];
    const os = ['Windows Server 2019', 'Windows Server 2022', 'Windows Server 2025'][pickIndex(random, [0.35, 0.45, 0.2])];
    const web = !sql && random() < 0.7;
    const viaWaf = web && random() < 0.2;
    const tags = {
      Application: app,
      Environment: random() < 0.15 ? 'Test' : 'Production',
      Owner: `${app.toLowerCase().replace(/ /g, '-')}@example.com`,
      InternetApp: viaWaf ? 'Yes' : 'No',
    };
    // About 4% of servers have no criticality tag, as happens in real estates.
    if (random() > 0.04) tags.Criticality = ['Critical', 'High', 'Medium', 'Low'][pickIndex(random, [0.15, 0.3, 0.4, 0.15])];
    // Every second pair of SQL servers forms an availability group with an A and a B member.
    const id = `srv-${String(i + 1).padStart(5, '0')}`;
    const server = {
      id,
      name: `${sql ? 'sql' : 'app'}-${short}-${String(i + 1).padStart(4, '0')}`,
      resourceGroup: `rg-${app.toLowerCase().replace(/ /g, '-')}`,
      region, role: sql ? 'SQL Server' : 'Application server', os,
      sqlVersion: sql ? ['SQL Server 2019', 'SQL Server 2022'][random() < 0.45 ? 0 : 1] : null,
      powerState: random() < 0.015 ? 'stopped' : 'running',
      publicIp: web && !viaWaf && random() < 0.03,
      tags,
      // Hidden from every tool. Tools only report the symptoms.
      hidden: {
        web, relay: web && random() < 0.16,
        fault: pick(random, sql ? [...SQL_FAULTS, ...FAULTS] : FAULTS),
        scanOffset: (i % 48) * 5,
      },
    };
    servers.push(server);
  }
  let group = 0;
  let previous = null;
  for (const s of servers) {
    if (s.role !== 'SQL Server') continue;
    if (previous) {
      const name = `AG-${String(++group).padStart(3, '0')}`;
      previous.tags.PatchGroup = `${name}/A`;
      s.tags.PatchGroup = `${name}/B`;
      previous = null;
    } else if (random() < 0.6) previous = s;
  }
  for (const s of servers) if (s.hidden.fault === 'ag_primary' && !s.tags.PatchGroup) s.hidden.fault = null;
  return servers;
}

function pickIndex(random, shares) {
  let r = random();
  for (let i = 0; i < shares.length; i++) { if (r < shares[i]) return i; r -= shares[i]; }
  return shares.length - 1;
}

// Three invented vulnerabilities. The CVE year 2099 makes it plain that they are not real.
export const VULNERABILITIES = [
  {
    cve: 'CVE-2099-10001', title: 'Windows web service remote code execution', cvss: 9.8,
    automatable: true, impact: 'total', kevFrom: 0, patchFrom: 0, kb: 'KB9900101',
    products: 'Windows Server 2019 and 2022 with the web service enabled',
    workaround: null,
    text: 'A remote attacker can run code by sending a crafted web request. No sign-in is needed. Attacks have been seen. Install KB9900101 and restart the server.',
    affects: s => s.hidden.web && s.os !== 'Windows Server 2025',
  },
  {
    cve: 'CVE-2099-10002', title: 'SQL Server elevation of privilege', cvss: 8.8,
    automatable: false, impact: 'total', kevFrom: 360, patchFrom: 0, kb: 'KB9900202',
    products: 'SQL Server 2019 and 2022',
    workaround: null,
    text: 'A signed-in user can gain full control of the database server. Install KB9900202. For availability groups, patch the secondary replica first.',
    affects: s => s.role === 'SQL Server',
  },
  {
    cve: 'CVE-2099-10003', title: 'Web relay module memory disclosure', cvss: 9.1,
    automatable: false, impact: 'partial', kevFrom: 0, patchFrom: 1440, kb: 'KB9900303',
    products: 'Windows Server with the optional web relay module',
    workaround: { action: 'disable_relay', label: 'Turn off the web relay module' },
    text: 'An attacker can read memory from the web relay module. Attacks have been seen and no fix is available yet. Until a fix is released, turn off the module.',
    affects: s => s.hidden.relay,
  },
];
