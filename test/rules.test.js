import assert from 'node:assert/strict';
import test from 'node:test';
import { compareItems, diagnose, statusFor, tierFor } from '../src/core/rules.js';

const NOW = Date.parse('2026-12-10T00:00:00Z');
const ago = hours => new Date(NOW - hours * 3600000).toISOString();
const base = { now: NOW, powerState: 'running', lastSeen: ago(1), run: null, finding: { status: 'OPEN', lastScannedAt: ago(1) }, fixedAt: null, patchAvailable: true };
const installed = { status: 'Succeeded', installedPatchCount: 1, finishedAt: ago(3), rebootStatus: 'Completed', rebootedAt: ago(2) };

test('unknown facts count as the worse case', () => {
  assert.equal(tierFor({ knownExploited: null, exposed: null, automatable: null, totalControl: null }), 1);
  assert.equal(tierFor({ knownExploited: false, exposed: false, automatable: false, totalControl: false }), 4);
});

test('a breached server goes first, and a missing tag ranks as critical', () => {
  const item = { compromised: false, attacked: false, exposed: false, tier: 1, criticality: 'High', serverId: 'b' };
  const sorted = [item, { ...item, serverId: 'c', criticality: null }, { ...item, serverId: 'd', tier: 2, compromised: true }].sort(compareItems);
  assert.deepEqual(sorted.map(i => i.serverId), ['d', 'c', 'b']);
});

test('an install only counts as verified after a newer clean scan', () => {
  assert.equal(statusFor({ ...base, run: installed, finding: { status: 'OPEN', lastScannedAt: ago(4) } }).status, 'awaiting');
  assert.equal(statusFor({ ...base, run: installed, finding: { status: 'RESOLVED', lastScannedAt: ago(1) } }).status, 'verified');
  assert.deepEqual(statusFor({ ...base, run: installed }), { status: 'pending', issue: 'disagree' });
});

test('success with nothing installed is not success', () => {
  assert.deepEqual(statusFor({ ...base, run: { ...installed, installedPatchCount: 0 } }), { status: 'pending', issue: 'notoffered' });
});

test('stopped and silent servers are unknown, never assumed safe', () => {
  assert.equal(statusFor({ ...base, powerState: 'stopped', finding: { status: 'RESOLVED', lastScannedAt: ago(1) } }).status, 'unknown');
  assert.equal(statusFor({ ...base, lastSeen: ago(30) }).status, 'unknown');
});

test('known errors get a fix, and unfamiliar ones say so', () => {
  assert.equal(diagnose('failed', { errorDetails: [{ code: '0x80070422', message: 'disabled' }] }).fix, 'enable_update_service');
  assert.deepEqual(((({ known, fix }) => ({ known, fix }))(diagnose('failed', { errorDetails: [{ code: 'X', message: 'Something new' }] }))), { known: false, fix: null });
});
