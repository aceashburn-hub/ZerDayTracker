// Builds the simulated server estate. Everything here is invented and seeded, so every run is the same.

export function rng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  next.state = () => a; // rng(state) carries on from here
  return next;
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
        web, formsAuth: web && random() < 0.16,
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

// Real vulnerabilities, checked on 29 December 2026 against Microsoft's CVE records and update pages and CISA's list.
// Only the servers they are placed on are invented. Which servers are affected, attacked or patched says nothing about any real system.
const guide = cve => `https://msrc.microsoft.com/update-guide/vulnerability/${cve}`;
const byOs = updates => s => updates.find(u => s.os === u.product).kb;
const DOTNET = [{ product: 'Windows Server 2019', kb: 'KB5137290' }, { product: 'Windows Server 2022', kb: 'KB5137287' }, { product: 'Windows Server 2025', kb: 'KB5137282' }];
const SQL = [{ product: 'SQL Server 2019', kb: 'KB5136060' }, { product: 'SQL Server 2022', kb: 'KB5133578' }];
const IIS = [{ product: 'Windows Server 2019', kb: 'KB5143582' }, { product: 'Windows Server 2022', kb: 'KB5143584' }, { product: 'Windows Server 2025', kb: 'KB5143580' }];

export const VULNERABILITIES = [
  {
    cve: 'CVE-2026-142748', title: '.NET Framework remote code execution', cvss: 9.8, automatable: true, impact: 'total',
    publishedAt: '2026-12-08T16:00:00Z', cisaAdded: '2026-12-09', cisaDue: '2026-12-12', source: guide('CVE-2026-142748'),
    products: 'ASP.NET applications on .NET Framework, on Windows Server 2019, 2022 and 2025',
    text: 'Code injection in the ASP.NET dynamic compilation pipeline. An attacker can run code with a crafted web request, without signing in. CISA lists it as exploited, including in ransomware attacks. Install the .NET Framework update for the server\'s Windows version.',
    updates: DOTNET, kbFor: byOs(DOTNET), affects: s => s.hidden.web,
  },
  {
    cve: 'CVE-2026-134102', title: 'SQL Server elevation of privilege', cvss: 8.8, automatable: false, impact: 'total',
    publishedAt: '2026-12-08T16:00:00Z', cisaAdded: null, cisaDue: null, source: guide('CVE-2026-134102'),
    products: 'SQL Server 2019 and 2022',
    text: 'A heap-based buffer overflow lets a signed-in user gain higher privileges over the network. It is not on CISA\'s exploited list. The updates listed are for SQL Server 2019 CU32 and SQL Server 2022 CU28.',
    updates: SQL, kbFor: s => SQL.find(u => u.product === s.sqlVersion).kb, affects: s => s.role === 'SQL Server',
  },
  {
    // Published during the event, on its second day.
    cve: 'CVE-2026-105519', title: 'IIS remote code execution', cvss: 8.1, automatable: false, impact: 'total',
    publishedAt: '2026-12-10T16:00:00Z', cisaAdded: '2026-12-10', cisaDue: '2026-12-13', source: guide('CVE-2026-105519'),
    products: 'IIS sites that use ASP.NET Forms authentication with access rules in configuration, on Windows Server 2019, 2022 and 2025',
    text: 'IIS resolves some paths wrongly, so an attacker who has not signed in can get past access rules and run code. It needs ASP.NET Forms authentication with access rules in configuration. CISA lists it as exploited. Install the out-of-band Windows update. The .NET Framework update for CVE-2026-142748 does not fix it.',
    updates: IIS, kbFor: byOs(IIS), affects: s => s.hidden.formsAuth,
  },
];
