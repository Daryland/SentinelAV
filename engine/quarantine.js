'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const QUARANTINE_CIPHER = 'aes-256-cbc';
const QUARANTINE_KEY_SEED = 'sentinel-av-quarantine-key-v1'; // stretched with PBKDF2

class QuarantineManager {
  constructor(db, userDataPath) {
    this.db = db;
    this.quarantineDir = path.join(userDataPath, 'quarantine');
    fs.mkdirSync(this.quarantineDir, { recursive: true });

    // Derive a stable AES key from the seed (not secret — purpose is to prevent
    // accidental execution, not forensic obfuscation)
    this._key = crypto.pbkdf2Sync(QUARANTINE_KEY_SEED, 'sentinel-salt', 10000, 32, 'sha256');
  }

  // ── Quarantine a file ─────────────────────────────────────────────────────────
  async quarantine(threatId, filePath) {
    try {
      if (!fs.existsSync(filePath)) {
        return { error: 'File not found' };
      }

      const fileName = path.basename(filePath);
      const quarantineFileName = `${threatId}_${Date.now()}_${fileName}.quar`;
      const quarantinePath = path.join(this.quarantineDir, quarantineFileName);

      // Read original file
      const originalData = fs.readFileSync(filePath);

      // Encrypt and write to quarantine
      const iv = crypto.randomBytes(16);
      const cipher = crypto.createCipheriv(QUARANTINE_CIPHER, this._key, iv);
      const encrypted = Buffer.concat([iv, cipher.update(originalData), cipher.final()]);
      fs.writeFileSync(quarantinePath, encrypted);

      // Remove original
      fs.unlinkSync(filePath);

      // Update DB
      this.db.updateThreatStatus(threatId, 'quarantined', { quarantinePath });

      return { success: true, quarantinePath };
    } catch (err) {
      return { error: err.message };
    }
  }

  // ── Restore a quarantined file ────────────────────────────────────────────────
  async restore(threatId) {
    try {
      const threat = this.db.getThreatById(threatId);
      if (!threat) return { error: 'Threat record not found' };
      if (threat.status !== 'quarantined') return { error: 'File is not quarantined' };

      const quarantinePath = threat.quarantine_path;
      if (!quarantinePath || !fs.existsSync(quarantinePath)) {
        return { error: 'Quarantine file not found' };
      }

      // Decrypt
      const encrypted = fs.readFileSync(quarantinePath);
      const iv = encrypted.slice(0, 16);
      const ciphertext = encrypted.slice(16);
      const decipher = crypto.createDecipheriv(QUARANTINE_CIPHER, this._key, iv);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

      // Restore to original path
      const restorePath = threat.original_path || threat.file_path;
      const restoreDir = path.dirname(restorePath);
      fs.mkdirSync(restoreDir, { recursive: true });
      fs.writeFileSync(restorePath, decrypted);

      // Remove quarantine file
      fs.unlinkSync(quarantinePath);

      // Update DB
      this.db.updateThreatStatus(threatId, 'restored');

      return { success: true, restoredPath: restorePath };
    } catch (err) {
      return { error: err.message };
    }
  }

  // ── Permanently delete quarantined file ────────────────────────────────────────
  async deletePermanently(threatId) {
    try {
      const threat = this.db.getThreatById(threatId);
      if (!threat) return { error: 'Threat record not found' };

      if (threat.quarantine_path && fs.existsSync(threat.quarantine_path)) {
        // Overwrite with random data before deleting (basic secure erase)
        const stat = fs.statSync(threat.quarantine_path);
        const random = crypto.randomBytes(Math.min(stat.size, 1024 * 1024));
        fs.writeFileSync(threat.quarantine_path, random);
        fs.unlinkSync(threat.quarantine_path);
      }

      this.db.updateThreatStatus(threatId, 'deleted');
      return { success: true };
    } catch (err) {
      return { error: err.message };
    }
  }

  // ── List quarantined files ────────────────────────────────────────────────────
  listQuarantined() {
    return this.db.getQuarantinedThreats();
  }
}

module.exports = { QuarantineManager };
