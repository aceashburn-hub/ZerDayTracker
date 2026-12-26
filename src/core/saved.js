// Explanations that Claude wrote in advance for the two errors that are not in the table of known causes.
// The dashboard shows them as saved, so the demo needs no Claude API key. In the Claude app, Claude reads the errors live.
import { FIXES } from './rules.js';

const SAVED = [
  [/application control policy blocked/i, {
    cause: 'The server\'s application control policy blocked a program that the update runs. The update is signed with a new certificate, and the policy has no rule that trusts it yet.',
    evidence: 'Publisher rule not found for certificate issued 2099-02-20',
    confidence: 'high', fix: 'allow_publisher',
    why: 'Once the policy trusts the new certificate, the update can run its helper program and finish.',
    caution: 'Ask the endpoint security team to confirm that the certificate really belongs to the vendor before they trust it.',
  }],
  [/hosts the primary replica of an availability group/i, {
    cause: 'This server is the active half of a SQL Server pair, and applications are connected to it. The update refuses to run there, because a restart would cut them off.',
    evidence: 'this instance hosts the primary replica of an availability group with connected sessions',
    confidence: 'high', fix: 'failover_replica',
    why: 'The error says the secondary replica is synchronized. Failing over moves the applications to it, and this server can then be patched.',
    caution: 'Agree a time with the application owner, because connections drop briefly during a failover.',
  }],
];

const textOf = issue => (issue.evidence ?? []).map(e => `${e.code} ${e.message}`).join(' ');

/** The saved explanation for a problem, or null. Its quoted evidence must appear in the real error message. */
export function savedExplanation(issue) {
  const text = textOf(issue);
  const found = SAVED.find(([pattern]) => pattern.test(text))?.[1];
  return found && Object.hasOwn(FIXES, found.fix) && text.includes(found.evidence) ? found : null;
}
