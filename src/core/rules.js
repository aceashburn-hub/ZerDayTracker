// Ranking, status and failure rules. Plain functions: the same facts always give the same answer.

export const DAY = 86400000;
export const TIERS = {
  1: { label: 'Tier 1', deadlineDays: 3 }, 2: { label: 'Tier 2', deadlineDays: 14 },
  3: { label: 'Tier 3', deadlineDays: 60 }, 4: { label: 'Tier 4', deadlineDays: null },
};

/** Tier for one server and one vulnerability. Unknown (null) facts count as the worse case. */
export function tierFor({ knownExploited, exposed, automatable, totalControl, compromised }) {
  const [k, e, a, t] = [knownExploited, exposed, automatable, totalControl].map(v => v ?? true);
  if (compromised) return 1;
  if (k && (e || t)) return 1;
  if (e && a && t) return 1;
  if (k || (e && (a || t))) return 2;
  if (e || a || t) return 3;
  return 4;
}

const CRITICALITY = { Critical: 0, High: 1, Medium: 2, Low: 3 };
/** A missing or unknown tag ranks with the most critical servers until someone sets it. */
export const criticalityRank = tag => CRITICALITY[tag] ?? 0;

export function compareItems(a, b) {
  return (b.compromised - a.compromised) || (a.tier - b.tier) || (b.attacked - a.attacked)
    || (b.exposed - a.exposed) || (criticalityRank(a.criticality) - criticalityRank(b.criticality)) || (a.serverId < b.serverId ? -1 : 1);
}

export function reasonsFor(item, vuln) {
  const reasons = [];
  if (item.compromised) reasons.push('Signs of a successful attack');
  if (item.attacked && !item.compromised) reasons.push('Attack attempts seen');
  if (vuln.knownExploited) reasons.push('Known to be exploited');
  if (item.exposed) reasons.push(item.behindWaf ? 'Reachable through the WAF' : 'Open to the internet');
  if (vuln.automatable) reasons.push('Attack can be automated');
  if (vuln.technicalImpact === 'total') reasons.push('Gives full control');
  reasons.push(item.criticality ? `${item.criticality} business criticality` : 'No criticality tag, treated as critical');
  return reasons;
}

export const STATUSES = {
  verified: 'Verified fixed', awaiting: 'Awaiting verification', reboot: 'Reboot needed', progress: 'In progress',
  failed: 'Failed', pending: 'Pending', nopatch: 'No patch available', unknown: 'Unknown', exception: 'Exception',
};

const time = v => (v ? Date.parse(v) : null);

/**
 * Work out one status from the evidence. The first match wins.
 * Returns {status, issue}, where issue names something that blocks progress.
 */
export function statusFor({ now, exceptionUntil, powerState, lastSeen, run, finding, fixedAt, patchAvailable }) {
  const installed = run?.status === 'Succeeded' && run.installedPatchCount > 0;
  const finished = time(run?.finishedAt);
  // A completed remediation newer than the last attempt means the server is ready to try again.
  const readyToRetry = fixedAt && finished && time(fixedAt) >= finished;
  if (exceptionUntil && time(exceptionUntil) > now) return { status: 'exception' };
  if (powerState !== 'running') return { status: 'unknown', issue: 'stopped' };
  if (!lastSeen || now - time(lastSeen) > DAY) return { status: 'unknown', issue: 'silent' };
  if (run && (run.status === 'NotStarted' || run.status === 'InProgress')) return { status: 'progress' };
  if (run?.status === 'Failed') return readyToRetry ? { status: 'pending', retry: true } : { status: 'failed', issue: 'failed' };
  if (installed && run.rebootStatus === 'Failed') return { status: 'reboot', issue: 'reboot' };
  if (installed && run.rebootStatus === 'Required') return { status: 'reboot', issue: 'reboot' };
  if (installed && run.rebootStatus === 'Started') return { status: 'reboot' };
  const effective = installed ? Math.max(finished, time(run.rebootedAt) ?? 0) : null;
  const scanned = time(finding?.lastScannedAt);
  if (finding?.status === 'RESOLVED' && (!installed || scanned > effective)) return { status: 'verified' };
  if (installed && !(scanned > effective)) return { status: 'awaiting' };
  if (installed) return readyToRetry ? { status: 'pending', retry: true } : { status: 'pending', issue: 'disagree' };
  if (!patchAvailable) return { status: 'nopatch' };
  if (run?.status === 'Succeeded') return readyToRetry ? { status: 'pending', retry: true } : { status: 'pending', issue: 'notoffered' };
  return { status: 'pending' };
}

/** The only actions the tracker can run. "who" says who normally carries it out. */
export const FIXES = {
  enable_update_service: { label: 'Turn on the Windows Update service', who: 'automation', risk: 'low' },
  reinstall_extension: { label: 'Reinstall the patch extension', who: 'automation', risk: 'low' },
  free_disk: { label: 'Free space on drive C', who: 'automation', risk: 'medium' },
  extend_window: { label: 'Extend the maintenance window', who: 'automation', risk: 'medium' },
  repair_agent: { label: 'Repair the VM agent', who: 'automation', risk: 'medium' },
  start_server: { label: 'Start the server', who: 'automation', risk: 'medium' },
  reboot: { label: 'Restart the server', who: 'automation', risk: 'medium' },
  enable_sql_updates: { label: 'Turn on SQL Server updates', who: 'automation', risk: 'medium' },
  repair_install: { label: 'Repair the installation and restart', who: 'automation', risk: 'medium' },
  failover_replica: { label: 'Fail over to the secondary replica', who: 'automation', risk: 'high' },
  fix_wsus_route: { label: 'Restore the route to the update server', who: 'Network team', risk: 'medium' },
  allow_publisher: { label: 'Allow the new publisher certificate', who: 'Endpoint security team', risk: 'high' },
  disable_relay: { label: 'Turn off the web relay module', who: 'automation', risk: 'medium', workaround: true },
};

/** Reasons are a fixed list, so visitors to an open demo cannot post their own text. */
export const EXCEPTION_REASONS = ['Server is being retired', 'Protected by another control', 'Waiting for a vendor to support the update', 'Business freeze period'];

const KNOWN = [
  [/0x80072EE2|0x8024402C|0x8024401C/i, 'Cannot reach the update server', 'fix_wsus_route'],
  [/0x80070422|0x8024002E/i, 'Windows Update service is turned off', 'enable_update_service'],
  [/0x80070005/i, 'Access denied or drive C is full', 'free_disk'],
  [/MaintenanceWindowExceeded/i, 'Maintenance window was too short', 'extend_window'],
  [/InternalExecutionError[\s\S]*Not Ready/i, 'VM agent is not ready', 'repair_agent'],
  [/VMExtensionProvisioningError/i, 'Patch extension failed to install', 'reinstall_extension'],
];
const BLOCKED = {
  stopped: ['Server is stopped', 'start_server'], silent: ['No recent data from the server', null],
  reboot: ['Restart is blocked by policy', 'reboot'], notoffered: ['SQL Server updates are turned off, so the update was never offered', 'enable_sql_updates'],
  disagree: ['Installed, but Wiz still finds the flaw', 'repair_install'],
};

/** Match a problem to a known cause. An unfamiliar error returns known: false and no suggested fix. */
export function diagnose(issue, run) {
  if (issue !== 'failed') { const [title, fix] = BLOCKED[issue]; return { key: issue, title, fix, known: true }; }
  const text = (run.errorDetails ?? []).map(e => `${e.code}: ${e.message}`).join('\n') || 'No error details were reported.';
  for (const [pattern, title, fix] of KNOWN) if (pattern.test(text)) return { key: fix, title, fix, known: true };
  // Group unfamiliar errors that differ only in names and numbers.
  const signature = text.toLowerCase().replace(/[a-z]+-[a-z]+-\d+/g, '#').replace(/\d+/g, '#').slice(0, 160);
  return { key: `unfamiliar:${hash(signature)}`, title: 'Unfamiliar error', fix: null, known: false };
}
function hash(text) { let h = 5381; for (const c of text) h = ((h * 33) ^ c.charCodeAt(0)) >>> 0; return h.toString(36); }
