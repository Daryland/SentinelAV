'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const axios = require('axios');

const VT_API_BASE = 'https://www.virustotal.com/api/v3';
const VT_RATE_LIMIT_MS = 15000; // 4 req/min on free tier → 15s between requests
const MAX_FILE_SIZE_BYTES = 256 * 1024 * 1024; // 256 MB — skip larger files

class SignatureScanner {
  constructor(db, apiKeys = {}) {
    this.db = db;
    this.vtApiKey = apiKeys.virusTotal || null;
    this._vtLastRequest = 0;
    this._vtQueue = Promise.resolve();
  }

  // ── SHA-256 computation ──────────────────────────────────────────────────────
  computeHash(filePath) {
    return new Promise((resolve, reject) => {
      try {
        const stat = fs.statSync(filePath);
        if (stat.size > MAX_FILE_SIZE_BYTES) {
          return resolve(null); // Skip huge files
        }
        const hash = crypto.createHash('sha256');
        const stream = fs.createReadStream(filePath);
        stream.on('data', (chunk) => hash.update(chunk));
        stream.on('end', () => resolve(hash.digest('hex')));
        stream.on('error', (err) => reject(err));
      } catch (err) {
        reject(err);
      }
    });
  }

  // ── Main scan entry point ────────────────────────────────────────────────────
  async scan(filePath, options = {}) {
    const result = {
      filePath,
      clean: true,
      threatName: null,
      confidence: 0,
      source: null,
      hash: null,
      fileSize: 0,
      skipped: false,
    };

    // Existence check
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch (_) {
      result.skipped = true;
      result.skipReason = 'file_not_accessible';
      return result;
    }

    result.fileSize = stat.size;

    // Compute hash
    let hash;
    try {
      hash = await this.computeHash(filePath);
    } catch (_) {
      result.skipped = true;
      result.skipReason = 'hash_failed';
      return result;
    }

    if (!hash) {
      result.skipped = true;
      result.skipReason = 'file_too_large';
      return result;
    }

    result.hash = hash;

    // 1. Local signature DB lookup (fast path)
    const localMatch = this.db.lookupHash(hash);
    if (localMatch) {
      result.clean = false;
      result.threatName = localMatch.threat_name;
      result.threatType = localMatch.threat_type;
      result.severity = localMatch.severity || 'High';
      result.confidence = 100;
      result.source = 'local';
      return result;
    }

    // 2. VirusTotal lookup (only for executables/scripts/docs, if key available)
    if (this.vtApiKey && options.virusTotalEnabled !== false) {
      const ext = path.extname(filePath).toLowerCase();
      const scanableExts = new Set([
        '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar',
        '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.zip', '.rar', '.7z',
        '.msi', '.scr', '.pif', '.com', '.lnk', '.hta', '.wsf',
      ]);
      if (scanableExts.has(ext)) {
        const vtResult = await this._queryVirusTotal(hash);
        if (vtResult && !vtResult.error) {
          if (vtResult.malicious) {
            result.clean = false;
            result.threatName = vtResult.threatName || 'VirusTotal Detected Threat';
            result.confidence = Math.min(100, Math.round((vtResult.maliciousCount / vtResult.total) * 100));
            result.source = 'virustotal';
            result.vtDetails = vtResult;
          } else {
            result.source = 'virustotal';
          }
        }
      }
    }

    return result;
  }

  // ── VirusTotal API ───────────────────────────────────────────────────────────
  async _queryVirusTotal(hash) {
    // Check cache first
    const cached = this.db.getCachedVT(hash);
    if (cached) {
      return {
        malicious: cached.malicious === 1,
        threatName: cached.threat_name,
        total: cached.total_engines,
        fromCache: true,
      };
    }

    if (!this.vtApiKey) return null;

    // Queue requests to respect rate limit
    return new Promise((resolve) => {
      this._vtQueue = this._vtQueue.then(async () => {
        const now = Date.now();
        const wait = VT_RATE_LIMIT_MS - (now - this._vtLastRequest);
        if (wait > 0) await new Promise(r => setTimeout(r, wait));
        this._vtLastRequest = Date.now();

        try {
          const resp = await axios.get(`${VT_API_BASE}/files/${hash}`, {
            headers: { 'x-apikey': this.vtApiKey },
            timeout: 10000,
          });

          const attrs = resp.data?.data?.attributes;
          if (!attrs) { resolve(null); return; }

          const stats = attrs.last_analysis_stats || {};
          const maliciousCount = stats.malicious || 0;
          const total = Object.values(stats).reduce((a, b) => a + b, 0);

          // Find most common threat name
          const results = attrs.last_analysis_results || {};
          const names = Object.values(results)
            .filter(r => r.category === 'malicious' && r.result)
            .map(r => r.result);
          const threatName = names[0] || null;

          const vtResult = {
            malicious: maliciousCount > 2, // >2 engines flagging = threat
            maliciousCount,
            total,
            threatName,
            date: attrs.last_analysis_date,
          };

          this.db.cacheVTResult(hash, vtResult);
          resolve(vtResult);
        } catch (err) {
          if (err.response?.status === 404) {
            // File not in VT — not necessarily clean, just unknown
            this.db.cacheVTResult(hash, { malicious: false, total: 0 });
            resolve({ malicious: false, total: 0, unknown: true });
          } else {
            resolve({ error: err.message });
          }
        }
      });
    });
  }

  // ── Batch scan ───────────────────────────────────────────────────────────────
  async* scanDirectory(dirPath, options = {}) {
    const { recursive = true, onProgress = null } = options;

    const walk = function*(dir) {
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (_) {
        return;
      }
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory() && recursive) {
          yield* walk(fullPath);
        } else if (entry.isFile()) {
          yield fullPath;
        }
      }
    };

    for (const filePath of walk(dirPath)) {
      const result = await this.scan(filePath, options);
      if (onProgress) onProgress(filePath);
      yield result;
    }
  }
}

module.exports = { SignatureScanner };
