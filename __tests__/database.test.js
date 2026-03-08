'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { ThreatDatabase } = require('../engine/database');

let db, tmpDir;

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-db-'));
  db = new ThreatDatabase(tmpDir);
  db.init();
});

afterAll(() => {
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ── Threat CRUD ───────────────────────────────────────────────────────────────
describe('Threat records', () => {
  let threatId;

  test('inserts threat record', () => {
    threatId = db.insertThreat({
      filePath: '/tmp/test-malware.exe',
      fileHash: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      threatName: 'TestTrojan.GenX',
      threatType: 'Trojan',
      severity: 'High',
      detectionMethod: 'signature',
      suspicionScore: 85,
    });
    expect(typeof threatId).toBe('number');
    expect(threatId).toBeGreaterThan(0);
  });

  test('retrieves threat by id', () => {
    const threat = db.getThreatById(threatId);
    expect(threat).toBeTruthy();
    expect(threat.threat_name).toBe('TestTrojan.GenX');
    expect(threat.severity).toBe('High');
    expect(threat.status).toBe('detected');
  });

  test('updates threat status', () => {
    db.updateThreatStatus(threatId, 'quarantined', { quarantinePath: '/quarantine/test.quar' });
    const updated = db.getThreatById(threatId);
    expect(updated.status).toBe('quarantined');
    expect(updated.quarantine_path).toBe('/quarantine/test.quar');
  });

  test('retrieves quarantined threats', () => {
    const quarantined = db.getQuarantinedThreats();
    expect(Array.isArray(quarantined)).toBe(true);
    expect(quarantined.some(t => t.id === threatId)).toBe(true);
  });

  test('retrieves all threats list', () => {
    const threats = db.getThreats();
    expect(Array.isArray(threats)).toBe(true);
    expect(threats.length).toBeGreaterThan(0);
  });
});

// ── Signature DB ──────────────────────────────────────────────────────────────
describe('Signature lookup', () => {
  // Use a runtime-unique hash to avoid collisions across test runs
  const testHash = require('crypto').createHash('sha256')
    .update('sentinel-test-' + Date.now() + Math.random())
    .digest('hex');

  test('returns null for unknown hash', () => {
    const result = db.lookupHash(testHash);
    expect(result).toBeNull();
  });

  test('finds added signature', () => {
    db.addSignature(testHash, 'TestVirus', 'Virus', 'High', 'test');
    const result = db.lookupHash(testHash);
    expect(result).toBeTruthy();
    expect(result.threat_name).toBe('TestVirus');
  });
});

// ── Whitelist ─────────────────────────────────────────────────────────────────
describe('Whitelist', () => {
  const testPath = '/usr/local/bin/safe-tool';

  test('adds path to whitelist', () => {
    const result = db.addToWhitelist(testPath);
    expect(result.success).toBe(true);
  });

  test('detects whitelisted path', () => {
    expect(db.isWhitelisted(testPath)).toBe(true);
  });

  test('returns false for non-whitelisted path', () => {
    expect(db.isWhitelisted('/tmp/random-unknown-file.exe')).toBe(false);
  });

  test('removes from whitelist', () => {
    db.removeFromWhitelist(testPath);
    expect(db.isWhitelisted(testPath)).toBe(false);
  });
});

// ── Activity log ──────────────────────────────────────────────────────────────
describe('Activity log', () => {
  test('logs and retrieves activity', () => {
    db.logActivity('test', 'Test activity message', 'info', '/tmp/file.txt');
    const log = db.getActivity(10);
    expect(Array.isArray(log)).toBe(true);
    expect(log.some(e => e.message === 'Test activity message')).toBe(true);
  });
});

// ── Stats ─────────────────────────────────────────────────────────────────────
describe('Stats', () => {
  test('returns stats object', () => {
    const stats = db.getStats();
    expect(stats).toHaveProperty('filesScannedToday');
    expect(stats).toHaveProperty('threatsBlocked');
    expect(stats).toHaveProperty('lastScanTime');
  });
});
