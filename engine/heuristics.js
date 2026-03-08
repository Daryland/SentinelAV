'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Suspicion score thresholds
const SCORE_FLAG_AI = 60;
const SCORE_AUTO_QUARANTINE = 80;

class HeuristicEngine {
  constructor() {
    // Pre-compiled suspicious string patterns
    this._suspiciousStrings = [
      /cmd\.exe\s+\/c/i,
      /powershell\s+-enc/i,
      /powershell\s+-e\s/i,
      /powershell\s+-nop/i,
      /powershell\s+-w\s+hidden/i,
      /wget\s+http/i,
      /curl\s+http/i,
      /WScript\.Shell/i,
      /Shell\.Application/i,
      /CreateObject\s*\(\s*["']WScript/i,
      /vssadmin\s+delete\s+shadows/i,
      /bcdedit\s+\/set\s+recoveryenabled\s+no/i,
      /net\s+user\s+.*\s+\/add/i,
      /netsh\s+advfirewall/i,
      /reg\s+add\s+.*\\Run/i,
      /schtasks\s+\/create/i,
      /mshta\s+http/i,
      /bitsadmin\s+\/transfer/i,
      /certutil\s+-decode/i,
    ];

    // Known packer/protector signatures (magic bytes in PE)
    this._packerMagic = [
      Buffer.from([0x55, 0x50, 0x58, 0x30]), // UPX0
      Buffer.from([0x55, 0x50, 0x58, 0x31]), // UPX1
      Buffer.from([0x4e, 0x53, 0x49, 0x53]), // NSIS
    ];
  }

  // ── Main analysis entry point ────────────────────────────────────────────────
  async analyze(filePath, fileHash = null) {
    const report = {
      filePath,
      suspicionScore: 0,
      flags: [],
      entropy: null,
      isPE: false,
      hasMacros: false,
      suspiciousStrings: [],
      fileType: null,
      recommendation: 'clean',
    };

    let buffer;
    try {
      const stat = fs.statSync(filePath);
      if (stat.size === 0) {
        report.flags.push('empty_file');
        return report;
      }
      // Read first 8KB for quick analysis + up to 1MB for string search
      buffer = Buffer.alloc(Math.min(stat.size, 1024 * 1024));
      const fd = fs.openSync(filePath, 'r');
      fs.readSync(fd, buffer, 0, buffer.length, 0);
      fs.closeSync(fd);
    } catch (_) {
      report.flags.push('read_error');
      return report;
    }

    const ext = path.extname(filePath).toLowerCase();
    const basename = path.basename(filePath).toLowerCase();

    // ── Rule 1: Extension/magic mismatch (+30) ──────────────────────────────
    report.isPE = this._isPEHeader(buffer);
    const imageExts = new Set(['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.svg', '.webp']);
    const pdfExts = new Set(['.pdf']);
    if (report.isPE && (imageExts.has(ext) || pdfExts.has(ext))) {
      report.suspicionScore += 30;
      report.flags.push('extension_mismatch_pe');
    }

    // ── Rule 2: High entropy (+25) ─────────────────────────────────────────────
    const entropy = this._calcEntropy(buffer.slice(0, 8192));
    report.entropy = Math.round(entropy * 100) / 100;
    if (entropy > 7.2) {
      report.suspicionScore += 25;
      report.flags.push(`high_entropy_${report.entropy}`);
    }

    // ── Rule 3: Suspicious strings (+20) ──────────────────────────────────────
    const content = buffer.toString('latin1');
    for (const pattern of this._suspiciousStrings) {
      const match = content.match(pattern);
      if (match) {
        report.suspiciousStrings.push(match[0].slice(0, 80));
        if (report.suspicionScore < 95) report.suspicionScore += 5;
      }
    }
    if (report.suspiciousStrings.length > 0) {
      report.flags.push(`suspicious_strings_${report.suspiciousStrings.length}`);
      // Cap bonus at +20 for strings category
      if (report.suspiciousStrings.length >= 3) {
        report.suspicionScore += 5; // extra for multiple hits
      }
    }

    // ── Rule 4: Office macros (+25) ───────────────────────────────────────────
    const officeExts = new Set(['.doc', '.docm', '.xls', '.xlsm', '.ppt', '.pptm']);
    if (officeExts.has(ext)) {
      report.hasMacros = this._hasOfficeMacros(buffer);
      if (report.hasMacros) {
        report.suspicionScore += 25;
        report.flags.push('office_macros');
        // Extra penalty if macros contain shell calls
        if (/AutoOpen|Auto_Open|Document_Open|Workbook_Open/i.test(content)) {
          report.suspicionScore += 10;
          report.flags.push('auto_execute_macro');
        }
      }
    }

    // ── Rule 5: LNK file pointing to system executable (+15) ─────────────────
    if (ext === '.lnk') {
      const lnkTarget = this._parseLnkTarget(buffer);
      if (lnkTarget && /system32|cmd\.exe|powershell|wscript|cscript/i.test(lnkTarget)) {
        report.suspicionScore += 15;
        report.flags.push(`suspicious_lnk_${lnkTarget.slice(0, 60)}`);
      }
    }

    // ── Rule 6: Unsigned PE in temp/downloads (+20) ───────────────────────────
    if (report.isPE) {
      const normalizedPath = filePath.replace(/\\/g, '/').toLowerCase();
      const suspiciousPaths = ['/temp/', '/tmp/', '/downloads/', '/appdata/local/temp/'];
      const inSuspiciousPath = suspiciousPaths.some(p => normalizedPath.includes(p));
      const hasVersionInfo = this._peHasVersionInfo(buffer);
      if (inSuspiciousPath && !hasVersionInfo) {
        report.suspicionScore += 20;
        report.flags.push('unsigned_pe_in_temp');
      }
    }

    // ── Rule 7: Known packer signatures (+15) ─────────────────────────────────
    for (const magic of this._packerMagic) {
      if (buffer.indexOf(magic) !== -1) {
        report.suspicionScore += 15;
        report.flags.push('known_packer');
        break;
      }
    }

    // ── Rule 8: Script file with encoded payload (+20) ───────────────────────
    const scriptExts = new Set(['.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.wsf']);
    if (scriptExts.has(ext)) {
      if (/[A-Za-z0-9+/]{100,}={0,2}/.test(content)) {
        // Long base64 string in script
        report.suspicionScore += 20;
        report.flags.push('base64_payload_in_script');
      }
    }

    // ── Recommendation ────────────────────────────────────────────────────────
    report.suspicionScore = Math.min(100, report.suspicionScore);
    if (report.suspicionScore >= SCORE_AUTO_QUARANTINE) {
      report.recommendation = 'auto_quarantine';
    } else if (report.suspicionScore >= SCORE_FLAG_AI) {
      report.recommendation = 'flag_for_ai';
    } else if (report.suspicionScore > 0) {
      report.recommendation = 'monitor';
    }

    return report;
  }

  // ── Entropy calculation ───────────────────────────────────────────────────────
  _calcEntropy(buffer) {
    if (!buffer || buffer.length === 0) return 0;
    const freq = new Array(256).fill(0);
    for (let i = 0; i < buffer.length; i++) freq[buffer[i]]++;
    let entropy = 0;
    const len = buffer.length;
    for (let i = 0; i < 256; i++) {
      if (freq[i] === 0) continue;
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  // ── PE header detection ───────────────────────────────────────────────────────
  _isPEHeader(buffer) {
    if (buffer.length < 4) return false;
    // DOS header: MZ
    if (buffer[0] !== 0x4D || buffer[1] !== 0x5A) return false;
    // PE offset at 0x3C
    if (buffer.length < 0x40) return false;
    const peOffset = buffer.readUInt32LE(0x3C);
    if (peOffset + 4 > buffer.length) return false;
    // PE signature
    return buffer[peOffset] === 0x50 && buffer[peOffset + 1] === 0x45 &&
           buffer[peOffset + 2] === 0x00 && buffer[peOffset + 3] === 0x00;
  }

  // ── PE version info check ──────────────────────────────────────────────────
  _peHasVersionInfo(buffer) {
    const versionStr = Buffer.from('VS_VERSION_INFO', 'utf16le');
    return buffer.indexOf(versionStr) !== -1;
  }

  // ── Office macro detection ────────────────────────────────────────────────────
  _hasOfficeMacros(buffer) {
    // OLE2 magic bytes: D0 CF 11 E0
    if (buffer[0] === 0xD0 && buffer[1] === 0xCF && buffer[2] === 0x11 && buffer[3] === 0xE0) {
      // Look for VBA signature in OLE stream
      const vbaMagic = Buffer.from([0xD0, 0xCF, 0x11, 0xE0]);
      const vbaStr = buffer.toString('latin1').includes('VBA');
      return vbaStr;
    }
    // OOXML (zip-based): check for vbaProject.bin inside
    if (buffer[0] === 0x50 && buffer[1] === 0x4B) {
      return buffer.toString('latin1').includes('vbaProject');
    }
    return false;
  }

  // ── LNK target extraction (minimal parser) ────────────────────────────────────
  _parseLnkTarget(buffer) {
    try {
      // LNK magic: 4C 00 00 00
      if (buffer[0] !== 0x4C || buffer[1] !== 0x00) return null;
      // Try to extract readable strings that look like paths
      const str = buffer.toString('latin1');
      const match = str.match(/[A-Z]:\\[^\x00-\x1F\x7F-\xFF]{3,200}/);
      return match ? match[0] : null;
    } catch (_) {
      return null;
    }
  }
}

// ── Ransomware Behavioral Monitor ─────────────────────────────────────────────
class RansomwareGuard {
  constructor() {
    // Map: processId -> Map<directory, { count, firstSeen, lastSeen }>
    this._processActivity = new Map();
    this.THRESHOLD_COUNT = 50;
    this.THRESHOLD_MS = 10000;
    this._callbacks = [];
  }

  onAlert(callback) {
    this._callbacks.push(callback);
  }

  recordFileEvent(filePath, processId = 'unknown') {
    const dir = path.dirname(filePath);
    const now = Date.now();

    if (!this._processActivity.has(processId)) {
      this._processActivity.set(processId, new Map());
    }
    const procMap = this._processActivity.get(processId);

    if (!procMap.has(dir)) {
      procMap.set(dir, { count: 0, firstSeen: now, lastSeen: now });
    }
    const entry = procMap.get(dir);
    entry.count++;
    entry.lastSeen = now;

    // Check threshold: >50 events in same dir within 10s
    if (entry.count >= this.THRESHOLD_COUNT) {
      const elapsed = entry.lastSeen - entry.firstSeen;
      if (elapsed <= this.THRESHOLD_MS) {
        const alert = {
          type: 'ransomware',
          processId,
          directory: dir,
          eventCount: entry.count,
          elapsedMs: elapsed,
          timestamp: now,
        };
        this._callbacks.forEach(cb => cb(alert));
        // Reset to avoid repeated alerts
        procMap.delete(dir);
      }
    }

    // Clean up old entries (>30s)
    for (const [d, e] of procMap.entries()) {
      if (now - e.lastSeen > 30000) procMap.delete(d);
    }
  }
}

module.exports = { HeuristicEngine, RansomwareGuard, SCORE_FLAG_AI, SCORE_AUTO_QUARANTINE };
