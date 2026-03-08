'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { HeuristicEngine, RansomwareGuard } = require('../engine/heuristics');

let engine, tmpDir;

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-heur-'));
  engine = new HeuristicEngine();
});

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ── Entropy calculation ───────────────────────────────────────────────────────
describe('Entropy calculation', () => {
  test('low entropy for plain text', async () => {
    const file = path.join(tmpDir, 'plaintext.txt');
    fs.writeFileSync(file, 'a'.repeat(8192));
    const report = await engine.analyze(file);
    // Repeated single char = 0 entropy
    expect(report.entropy).toBe(0);
  });

  test('high entropy for random bytes', async () => {
    const file = path.join(tmpDir, 'random.bin');
    const random = require('crypto').randomBytes(8192);
    fs.writeFileSync(file, random);
    const report = await engine.analyze(file);
    // Random data should be near 8 bits entropy
    expect(report.entropy).toBeGreaterThan(7.0);
    expect(report.flags.some(f => f.startsWith('high_entropy'))).toBe(true);
    expect(report.suspicionScore).toBeGreaterThanOrEqual(25);
  });
});

// ── Suspicious string detection ───────────────────────────────────────────────
describe('Suspicious string detection', () => {
  test('flags powershell encoded command', async () => {
    const file = path.join(tmpDir, 'payload.ps1');
    fs.writeFileSync(file, 'powershell -enc dGVzdA==');
    const report = await engine.analyze(file);
    expect(report.suspiciousStrings.length).toBeGreaterThan(0);
    expect(report.suspicionScore).toBeGreaterThan(0);
  });

  test('flags vssadmin shadow deletion', async () => {
    const file = path.join(tmpDir, 'ransom.bat');
    fs.writeFileSync(file, 'vssadmin delete shadows /all /quiet\nbcdedit /set recoveryenabled no');
    const report = await engine.analyze(file);
    expect(report.suspiciousStrings.length).toBeGreaterThanOrEqual(2);
  });

  test('does not flag clean file', async () => {
    const file = path.join(tmpDir, 'hello.txt');
    fs.writeFileSync(file, 'Hello, World! This is a clean file.');
    const report = await engine.analyze(file);
    expect(report.recommendation).toBe('clean');
    expect(report.suspicionScore).toBe(0);
  });
});

// ── Empty file handling ───────────────────────────────────────────────────────
describe('Edge cases', () => {
  test('handles empty file without crashing', async () => {
    const file = path.join(tmpDir, 'empty.bin');
    fs.writeFileSync(file, '');
    const report = await engine.analyze(file);
    expect(report).toBeDefined();
    expect(report.flags).toContain('empty_file');
  });

  test('handles unreadable path gracefully', async () => {
    const report = await engine.analyze('/nonexistent/path/file.exe');
    expect(report.flags).toContain('read_error');
  });
});

// ── Ransomware guard ──────────────────────────────────────────────────────────
describe('RansomwareGuard', () => {
  test('triggers alert on >50 events in <10 seconds', (done) => {
    const guard = new RansomwareGuard();
    guard.THRESHOLD_COUNT = 10; // Lower threshold for testing
    guard.THRESHOLD_MS = 5000;

    guard.onAlert((alert) => {
      expect(alert.type).toBe('ransomware');
      expect(alert.eventCount).toBeGreaterThanOrEqual(10);
      done();
    });

    const testDir = path.join(tmpDir, 'testdir');
    for (let i = 0; i < 10; i++) {
      guard.recordFileEvent(path.join(testDir, `file${i}.txt`), 'test-process-1');
    }
  });

  test('does not trigger for events in different directories', () => {
    const guard = new RansomwareGuard();
    guard.THRESHOLD_COUNT = 5;
    let alertFired = false;
    guard.onAlert(() => { alertFired = true; });

    // Spread events across different directories
    for (let i = 0; i < 10; i++) {
      guard.recordFileEvent(path.join(tmpDir, `dir${i}`, 'file.txt'), 'test-process-2');
    }

    expect(alertFired).toBe(false);
  });
});
