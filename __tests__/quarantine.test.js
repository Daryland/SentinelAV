'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { ThreatDatabase } = require('../engine/database');
const { QuarantineManager } = require('../engine/quarantine');

let db, quarantine, tmpDir;

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-quarantine-'));
  db = new ThreatDatabase(tmpDir);
  db.init();
  quarantine = new QuarantineManager(db, tmpDir);
});

afterAll(() => {
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe('QuarantineManager', () => {
  let threatId;
  const testContent = 'This is a simulated malicious file content.';

  test('quarantines a file successfully', async () => {
    // Create a test file to quarantine
    const testFile = path.join(tmpDir, 'malware-sample.exe');
    fs.writeFileSync(testFile, testContent);

    // Record in DB
    threatId = db.insertThreat({
      filePath: testFile,
      threatName: 'TestMalware',
      severity: 'High',
    });

    const result = await quarantine.quarantine(threatId, testFile);

    expect(result.success).toBe(true);
    expect(result.quarantinePath).toBeDefined();

    // Original file should be gone
    expect(fs.existsSync(testFile)).toBe(false);

    // Quarantine file should exist
    expect(fs.existsSync(result.quarantinePath)).toBe(true);

    // Quarantine file should not be readable as original content (it's encrypted)
    const quarantineContent = fs.readFileSync(result.quarantinePath);
    expect(quarantineContent.toString()).not.toBe(testContent);
  });

  test('restores a quarantined file', async () => {
    const restoreTarget = path.join(tmpDir, 'restored-malware.exe');

    // Update the threat record so the restore path is within our test dir
    db.db.prepare(
      "UPDATE threats SET original_path = ? WHERE id = ?"
    ).run(restoreTarget, threatId);

    const result = await quarantine.restore(threatId);

    expect(result.success).toBe(true);
    expect(fs.existsSync(restoreTarget)).toBe(true);

    // Content should match original
    const restoredContent = fs.readFileSync(restoreTarget, 'utf8');
    expect(restoredContent).toBe(testContent);
  });

  test('deletes quarantined file permanently', async () => {
    // Re-quarantine
    const testFile = path.join(tmpDir, 'malware-sample2.exe');
    fs.writeFileSync(testFile, 'test content');
    const newThreatId = db.insertThreat({ filePath: testFile, threatName: 'TestMalware2', severity: 'Medium' });
    const q = await quarantine.quarantine(newThreatId, testFile);

    const result = await quarantine.deletePermanently(newThreatId);
    expect(result.success).toBe(true);
    expect(fs.existsSync(q.quarantinePath)).toBe(false);
  });

  test('returns error for non-existent file quarantine', async () => {
    const threatId2 = db.insertThreat({ filePath: '/nonexistent.exe', threatName: 'Ghost', severity: 'Low' });
    const result = await quarantine.quarantine(threatId2, '/nonexistent.exe');
    expect(result.error).toBeDefined();
  });
});
