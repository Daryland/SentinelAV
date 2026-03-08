'use strict';

const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

class ThreatDatabase {
  constructor(userDataPath) {
    this.dbPath = path.join(userDataPath, 'sentinel.db');
    this.sigDbPath = path.join(__dirname, '..', 'signatures', 'db', 'signatures.db');
    this.db = null;
    this.sigDb = null;
  }

  init() {
    // Main threat/event database
    this.db = new Database(this.dbPath);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this._createMainSchema();

    // Signature database (read + write for caching VT results)
    const sigDir = path.dirname(this.sigDbPath);
    fs.mkdirSync(sigDir, { recursive: true });
    this.sigDb = new Database(this.sigDbPath);
    this.sigDb.pragma('journal_mode = WAL');
    this._createSigSchema();

    return this;
  }

  _createMainSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS threats (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path   TEXT NOT NULL,
        file_hash   TEXT,
        threat_name TEXT,
        threat_type TEXT,
        severity    TEXT CHECK(severity IN ('Critical','High','Medium','Low')),
        detection_method TEXT,
        suspicion_score  INTEGER DEFAULT 0,
        ai_explanation   TEXT,
        ai_recommendation TEXT,
        ai_iocs          TEXT,
        status      TEXT DEFAULT 'detected' CHECK(status IN ('detected','quarantined','deleted','whitelisted','restored')),
        quarantine_path TEXT,
        original_path   TEXT,
        detected_at DATETIME DEFAULT (datetime('now')),
        updated_at  DATETIME DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS scan_history (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_type     TEXT NOT NULL,
        paths_scanned TEXT,
        files_scanned INTEGER DEFAULT 0,
        threats_found INTEGER DEFAULT 0,
        duration_ms   INTEGER,
        status        TEXT DEFAULT 'running' CHECK(status IN ('running','complete','cancelled','error')),
        started_at    DATETIME DEFAULT (datetime('now')),
        completed_at  DATETIME
      );

      CREATE TABLE IF NOT EXISTS activity_log (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        type      TEXT NOT NULL,
        message   TEXT NOT NULL,
        severity  TEXT DEFAULT 'info',
        file_path TEXT,
        metadata  TEXT,
        logged_at DATETIME DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS whitelist (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        path        TEXT UNIQUE NOT NULL,
        hash        TEXT,
        added_by    TEXT DEFAULT 'user',
        added_at    DATETIME DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_threats_hash     ON threats(file_hash);
      CREATE INDEX IF NOT EXISTS idx_threats_status   ON threats(status);
      CREATE INDEX IF NOT EXISTS idx_threats_detected ON threats(detected_at);
      CREATE INDEX IF NOT EXISTS idx_activity_logged  ON activity_log(logged_at);
    `);
  }

  _createSigSchema() {
    this.sigDb.exec(`
      CREATE TABLE IF NOT EXISTS signatures (
        hash        TEXT PRIMARY KEY,
        threat_name TEXT NOT NULL,
        threat_type TEXT,
        severity    TEXT,
        source      TEXT DEFAULT 'local',
        added_at    DATETIME DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS vt_cache (
        hash          TEXT PRIMARY KEY,
        malicious     INTEGER DEFAULT 0,
        threat_name   TEXT,
        total_engines INTEGER,
        scan_date     TEXT,
        cached_at     DATETIME DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS yara_rules (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        name      TEXT UNIQUE NOT NULL,
        rule_text TEXT NOT NULL,
        category  TEXT,
        enabled   INTEGER DEFAULT 1,
        added_at  DATETIME DEFAULT (datetime('now'))
      );
    `);

    // Seed with EICAR test signature
    const eicarHash = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
    const existing = this.sigDb.prepare('SELECT hash FROM signatures WHERE hash = ?').get(eicarHash);
    if (!existing) {
      this.sigDb.prepare(
        'INSERT OR IGNORE INTO signatures (hash, threat_name, threat_type, severity) VALUES (?, ?, ?, ?)'
      ).run(eicarHash, 'EICAR-Test-File', 'TestFile', 'Low');
    }
  }

  // ── Signature lookups ────────────────────────────────────────────────────────
  lookupHash(hash) {
    return this.sigDb.prepare('SELECT * FROM signatures WHERE hash = ?').get(hash) || null;
  }

  getCachedVT(hash) {
    const row = this.sigDb.prepare(
      "SELECT * FROM vt_cache WHERE hash = ? AND datetime(cached_at, '+24 hours') > datetime('now')"
    ).get(hash);
    return row || null;
  }

  cacheVTResult(hash, result) {
    this.sigDb.prepare(`
      INSERT OR REPLACE INTO vt_cache (hash, malicious, threat_name, total_engines, scan_date, cached_at)
      VALUES (?, ?, ?, ?, ?, datetime('now'))
    `).run(hash, result.malicious ? 1 : 0, result.threatName || null, result.total || 0, result.date || null);
  }

  addSignature(hash, threatName, threatType, severity, source = 'feed') {
    return this.sigDb.prepare(`
      INSERT OR REPLACE INTO signatures (hash, threat_name, threat_type, severity, source)
      VALUES (?, ?, ?, ?, ?)
    `).run(hash, threatName, threatType, severity, source);
  }

  // ── Threat records ───────────────────────────────────────────────────────────
  insertThreat(threat) {
    const stmt = this.db.prepare(`
      INSERT INTO threats (file_path, file_hash, threat_name, threat_type, severity,
        detection_method, suspicion_score, ai_explanation, ai_recommendation, ai_iocs,
        status, original_path)
      VALUES (@filePath, @fileHash, @threatName, @threatType, @severity,
        @detectionMethod, @suspicionScore, @aiExplanation, @aiRecommendation, @aiIocs,
        @status, @originalPath)
    `);
    const info = stmt.run({
      filePath: threat.filePath,
      fileHash: threat.fileHash || null,
      threatName: threat.threatName || 'Unknown Threat',
      threatType: threat.threatType || 'Unknown',
      severity: threat.severity || 'Medium',
      detectionMethod: threat.detectionMethod || 'signature',
      suspicionScore: threat.suspicionScore || 0,
      aiExplanation: threat.aiExplanation || null,
      aiRecommendation: threat.aiRecommendation || null,
      aiIocs: threat.aiIocs ? JSON.stringify(threat.aiIocs) : null,
      status: threat.status || 'detected',
      originalPath: threat.originalPath || threat.filePath,
    });
    return info.lastInsertRowid;
  }

  updateThreatStatus(id, status, extraFields = {}) {
    const sets = ["status = ?", "updated_at = datetime('now')"];
    const vals = [status];
    if (extraFields.quarantinePath) {
      sets.push('quarantine_path = ?');
      vals.push(extraFields.quarantinePath);
    }
    vals.push(id);
    this.db.prepare(`UPDATE threats SET ${sets.join(', ')} WHERE id = ?`).run(...vals);
  }

  getThreats(limit = 200) {
    return this.db.prepare(
      'SELECT * FROM threats ORDER BY detected_at DESC LIMIT ?'
    ).all(limit);
  }

  getThreatById(id) {
    return this.db.prepare('SELECT * FROM threats WHERE id = ?').get(id);
  }

  getQuarantinedThreats() {
    return this.db.prepare(
      "SELECT * FROM threats WHERE status = 'quarantined' ORDER BY detected_at DESC"
    ).all();
  }

  // ── Scan history ─────────────────────────────────────────────────────────────
  startScanRecord(type, paths) {
    const info = this.db.prepare(`
      INSERT INTO scan_history (scan_type, paths_scanned, status)
      VALUES (?, ?, 'running')
    `).run(type, JSON.stringify(paths));
    return info.lastInsertRowid;
  }

  completeScanRecord(id, { filesScanned, threatsFound, durationMs, status = 'complete' }) {
    this.db.prepare(`
      UPDATE scan_history
      SET files_scanned = ?, threats_found = ?, duration_ms = ?,
          status = ?, completed_at = datetime('now')
      WHERE id = ?
    `).run(filesScanned, threatsFound, durationMs, status, id);
  }

  getScanHistory(limit = 100) {
    return this.db.prepare(
      'SELECT * FROM scan_history ORDER BY started_at DESC LIMIT ?'
    ).all(limit);
  }

  getStats() {
    const today = this.db.prepare(
      "SELECT COUNT(*) as count FROM scan_history WHERE date(started_at) = date('now')"
    ).get();
    const threatsBlocked = this.db.prepare(
      "SELECT COUNT(*) as count FROM threats WHERE status IN ('quarantined','deleted')"
    ).get();
    const lastScan = this.db.prepare(
      "SELECT started_at FROM scan_history ORDER BY started_at DESC LIMIT 1"
    ).get();

    return {
      filesScannedToday: today.count || 0,
      threatsBlocked: threatsBlocked.count || 0,
      lastScanTime: lastScan ? lastScan.started_at : null,
    };
  }

  // ── Activity log ─────────────────────────────────────────────────────────────
  logActivity(type, message, severity = 'info', filePath = null, metadata = null) {
    this.db.prepare(`
      INSERT INTO activity_log (type, message, severity, file_path, metadata)
      VALUES (?, ?, ?, ?, ?)
    `).run(type, message, severity, filePath, metadata ? JSON.stringify(metadata) : null);
  }

  getActivity(limit = 100) {
    return this.db.prepare(
      'SELECT * FROM activity_log ORDER BY logged_at DESC LIMIT ?'
    ).all(limit);
  }

  // ── Whitelist ────────────────────────────────────────────────────────────────
  addToWhitelist(filePath, hash = null) {
    try {
      this.db.prepare(
        'INSERT OR IGNORE INTO whitelist (path, hash) VALUES (?, ?)'
      ).run(filePath, hash);
      return { success: true };
    } catch (err) {
      return { error: err.message };
    }
  }

  removeFromWhitelist(filePath) {
    this.db.prepare('DELETE FROM whitelist WHERE path = ?').run(filePath);
    return { success: true };
  }

  isWhitelisted(filePath) {
    return !!this.db.prepare('SELECT 1 FROM whitelist WHERE path = ?').get(filePath);
  }

  getWhitelist() {
    return this.db.prepare('SELECT * FROM whitelist ORDER BY added_at DESC').all();
  }

  close() {
    if (this.db) this.db.close();
    if (this.sigDb) this.sigDb.close();
  }
}

module.exports = { ThreatDatabase };
