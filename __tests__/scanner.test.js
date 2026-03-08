'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { SignatureScanner } = require('../engine/scanner');
const { ThreatDatabase } = require('../engine/database');

// Use a temp dir for test DB
let db, scanner, tmpDir;

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-test-'));
  db = new ThreatDatabase(tmpDir);
  db.init();
  scanner = new SignatureScanner(db, {});
});

afterAll(() => {
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ── SHA-256 accuracy ──────────────────────────────────────────────────────────
describe('SHA-256 hash computation', () => {
  test('matches known hash', async () => {
    const file = path.join(tmpDir, 'test.txt');
    fs.writeFileSync(file, 'hello world');
    const hash = await scanner.computeHash(file);
    // Known SHA-256 of "hello world"
    expect(hash).toBe('b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9');
  });

  test('handles empty file', async () => {
    const file = path.join(tmpDir, 'empty.txt');
    fs.writeFileSync(file, '');
    const hash = await scanner.computeHash(file);
    expect(typeof hash).toBe('string');
    expect(hash).toHaveLength(64);
  });

  test('rejects non-existent file', async () => {
    await expect(scanner.computeHash('/nonexistent/path/file.bin')).rejects.toThrow();
  });
});

// ── EICAR test file detection ─────────────────────────────────────────────────
describe('EICAR detection', () => {
  test('detects EICAR standard test file by hash', async () => {
    // EICAR string (safe test sequence — not actual malware)
    const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    const file = path.join(tmpDir, 'eicar.com');
    fs.writeFileSync(file, eicar, 'ascii');

    // Pre-seed the EICAR hash
    const hash = await scanner.computeHash(file);
    db.addSignature(hash, 'EICAR-Test-File', 'TestFile', 'Low', 'local');

    const result = await scanner.scan(file, { virusTotalEnabled: false });
    expect(result.clean).toBe(false);
    expect(result.threatName).toBe('EICAR-Test-File');
    expect(result.source).toBe('local');
  });

  test('returns clean for benign file', async () => {
    const file = path.join(tmpDir, 'clean.txt');
    fs.writeFileSync(file, 'This is a completely clean text file.');
    const result = await scanner.scan(file, { virusTotalEnabled: false });
    expect(result.clean).toBe(true);
  });
});

// ── File size limits ──────────────────────────────────────────────────────────
describe('File access', () => {
  test('skips non-existent file gracefully', async () => {
    const result = await scanner.scan('/tmp/definitely-does-not-exist-sentinel-test.exe', { virusTotalEnabled: false });
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('file_not_accessible');
  });
});
