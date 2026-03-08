'use strict';

const EventEmitter = require('events');
const path = require('path');
const fs = require('fs');
const os = require('os');

const { ThreatDatabase } = require('./database');
const { SignatureScanner } = require('./scanner');
const { HeuristicEngine, RansomwareGuard, SCORE_FLAG_AI, SCORE_AUTO_QUARANTINE } = require('./heuristics');
const { QuarantineManager } = require('./quarantine');
const { FileWatcher, getDefaultWatchPaths } = require('./watcher');
const { AlertSystem } = require('./alerts');

// Lazy-load AI analyzer to avoid startup delays
let AIAnalyzer = null;

class CoreEngine extends EventEmitter {
  constructor(settings, userDataPath) {
    super();
    this.settings = settings;
    this.userDataPath = userDataPath;

    // Instantiate subsystems
    this.db = new ThreatDatabase(userDataPath);
    this.alerts = null;         // initialized in init()
    this.scanner = null;
    this.heuristics = new HeuristicEngine();
    this.ransomwareGuard = new RansomwareGuard();
    this.quarantine = null;
    this.watcher = null;

    // Scan state
    this._scanRunning = false;
    this._scanCancelRequested = false;
    this._currentScanId = null;
    this._scanStartTime = null;
    this._scanStats = { filesScanned: 0, threatsFound: 0 };

    // API keys (loaded lazily from keychain)
    this._apiKeys = {};
  }

  async init() {
    this.db.init();

    this.alerts = new AlertSystem(this.db);
    this.quarantine = new QuarantineManager(this.db, this.userDataPath);

    // Load API keys
    await this._loadApiKeys();

    this.scanner = new SignatureScanner(this.db, this._apiKeys);

    // Wire alert events upward
    this.alerts.on('threat:detected', (d) => this.emit('threat:detected', d));
    this.alerts.on('ransomware:alert', (d) => this.emit('ransomware:alert', d));
    this.alerts.on('scan:progress', (d) => this.emit('scan:progress', d));
    this.alerts.on('scan:complete', (d) => this.emit('scan:complete', d));
    this.alerts.on('activity', (d) => this.emit('activity', d));

    // Ransomware guard alerts
    this.ransomwareGuard.onAlert((alert) => {
      this.alerts.ransomware(alert);
    });

    // Set up own app paths as ignored in watcher
    const ignorePaths = [
      this.userDataPath,
      path.join(this.userDataPath, 'quarantine'),
      path.join(__dirname, '..'), // App directory
    ];

    this.watcher = new FileWatcher({
      extraPaths: this.settings.watchedPaths || [],
      ignorePaths,
    });

    this.watcher.on('file', (event) => this._onWatchedFile(event));
    this.watcher.on('error', (err) => this.emit('error', err));

    this.alerts.info('Sentinel AV engine initialized');
  }

  // ── Real-time protection ──────────────────────────────────────────────────────
  async startWatcher() {
    if (this.watcher && !this.watcher.isRunning) {
      this.watcher.start();
      this.alerts.info('Real-time protection enabled');
      this.emit('scan:status', 'protected');
    }
  }

  async stopWatcher() {
    if (this.watcher && this.watcher.isRunning) {
      this.watcher.stop();
      this.alerts.info('Real-time protection disabled');
      this.emit('scan:status', 'disabled');
    }
  }

  // ── File event handler (real-time) ────────────────────────────────────────────
  async _onWatchedFile({ filePath, eventType }) {
    // Skip whitelisted
    if (this.db.isWhitelisted(filePath)) return;

    // Record for ransomware guard
    this.ransomwareGuard.recordFileEvent(filePath);

    // Signature scan
    const sigResult = await this.scanner.scan(filePath, {
      virusTotalEnabled: this.settings.virusTotalEnabled,
    });

    if (sigResult.skipped) return;

    // Heuristic scan
    const heurResult = await this.heuristics.analyze(filePath, sigResult.hash);

    await this._processResults(filePath, sigResult, heurResult, 'realtime');
  }

  // ── On-demand scan ────────────────────────────────────────────────────────────
  async startScan(type, targetPaths) {
    if (this._scanRunning) {
      return { error: 'Scan already running' };
    }

    this._scanRunning = true;
    this._scanCancelRequested = false;
    this._scanStats = { filesScanned: 0, threatsFound: 0 };
    this._scanStartTime = Date.now();

    // Resolve paths
    let paths = [];
    if (type === 'downloads') {
      paths = [path.join(os.homedir(), 'Downloads')];
    } else if (type === 'file' || type === 'folder') {
      paths = Array.isArray(targetPaths) ? targetPaths : [targetPaths];
    } else if (type === 'system') {
      paths = getDefaultWatchPaths();
      if (process.platform === 'win32') {
        paths.push('C:\\Program Files', 'C:\\Program Files (x86)');
      }
    } else {
      paths = targetPaths || [];
    }

    this._currentScanId = this.db.startScanRecord(type, paths);
    this.emit('scan:status', 'scanning');
    this.alerts.info(`Starting ${type} scan on ${paths.length} path(s)`);

    try {
      await this._runScan(paths, type);
    } catch (err) {
      this.db.completeScanRecord(this._currentScanId, {
        ...this._scanStats,
        durationMs: Date.now() - this._scanStartTime,
        status: 'error',
      });
    } finally {
      this._scanRunning = false;
    }

    return { scanId: this._currentScanId };
  }

  async _runScan(paths, type) {
    for (const scanPath of paths) {
      if (this._scanCancelRequested) break;

      let stat;
      try {
        stat = fs.statSync(scanPath);
      } catch (_) {
        continue;
      }

      if (stat.isFile()) {
        await this._scanSingleFile(scanPath);
      } else if (stat.isDirectory()) {
        await this._scanDirectory(scanPath);
      }
    }

    const duration = Date.now() - this._scanStartTime;
    const status = this._scanCancelRequested ? 'cancelled' : 'complete';

    this.db.completeScanRecord(this._currentScanId, {
      ...this._scanStats,
      durationMs: duration,
      status,
    });

    const summary = {
      scanId: this._currentScanId,
      filesScanned: this._scanStats.filesScanned,
      threatsFound: this._scanStats.threatsFound,
      durationMs: duration,
      status,
    };

    this.alerts.scanComplete(summary);
    this.emit('scan:status', 'protected');
  }

  async _scanSingleFile(filePath) {
    if (this._scanCancelRequested) return;
    if (this.db.isWhitelisted(filePath)) return;

    this._scanStats.filesScanned++;

    this.alerts.scanProgress({
      scanId: this._currentScanId,
      currentFile: filePath,
      filesScanned: this._scanStats.filesScanned,
      threatsFound: this._scanStats.threatsFound,
    });

    const sigResult = await this.scanner.scan(filePath, {
      virusTotalEnabled: this.settings.virusTotalEnabled,
    });

    if (sigResult.skipped) return;

    const heurResult = await this.heuristics.analyze(filePath, sigResult.hash);
    await this._processResults(filePath, sigResult, heurResult, 'scan');
  }

  async _scanDirectory(dirPath) {
    let entries;
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (_) {
      return;
    }

    for (const entry of entries) {
      if (this._scanCancelRequested) break;
      const fullPath = path.join(dirPath, entry.name);

      // Skip app directory
      if (fullPath.replace(/\\/g, '/').startsWith(
        this.userDataPath.replace(/\\/g, '/')
      )) continue;

      if (entry.isDirectory()) {
        await this._scanDirectory(fullPath);
      } else if (entry.isFile()) {
        await this._scanSingleFile(fullPath);
      }
    }
  }

  // ── Result processing + AI escalation ────────────────────────────────────────
  async _processResults(filePath, sigResult, heurResult, source) {
    const isThreat = !sigResult.clean;
    const needsAI = !isThreat && heurResult.suspicionScore >= SCORE_FLAG_AI;
    const autoQuarantine = !isThreat && heurResult.suspicionScore >= SCORE_AUTO_QUARANTINE;

    if (!isThreat && !needsAI && !autoQuarantine) return;

    let aiAnalysis = null;
    if ((isThreat || needsAI) && this.settings.aiAnalysis) {
      try {
        if (!AIAnalyzer) {
          AIAnalyzer = require('../ai/analyzer');
        }
        const apiKey = this._apiKeys.anthropic;
        if (apiKey) {
          aiAnalysis = await AIAnalyzer.analyzeWithClaude(
            { filePath, fileHash: sigResult.hash, fileSize: sigResult.fileSize },
            heurResult,
            apiKey
          );
        }
      } catch (_) {}
    }

    const threatRecord = {
      filePath,
      fileHash: sigResult.hash,
      threatName: sigResult.threatName || aiAnalysis?.threatType || (heurResult.flags[0] || 'Suspicious File'),
      threatType: aiAnalysis?.threatType || 'Unknown',
      severity: aiAnalysis?.severity || sigResult.severity || this._scoreToSeverity(heurResult.suspicionScore),
      detectionMethod: isThreat ? sigResult.source : 'heuristic',
      suspicionScore: heurResult.suspicionScore,
      aiExplanation: aiAnalysis?.explanation || null,
      aiRecommendation: aiAnalysis?.recommendation || null,
      aiIocs: aiAnalysis?.iocs || null,
      status: 'detected',
      originalPath: filePath,
    };

    const threatId = this.db.insertThreat(threatRecord);
    threatRecord.id = threatId;

    this.alerts.threat(threatRecord);
    this._scanStats.threatsFound++;

    // Auto-quarantine if score is high enough or signature match
    const shouldAutoQuarantine = isThreat || autoQuarantine ||
      aiAnalysis?.recommendation === 'Quarantine';

    if (shouldAutoQuarantine) {
      await this.quarantine.quarantine(threatId, filePath);
    }
  }

  _scoreToSeverity(score) {
    if (score >= 85) return 'Critical';
    if (score >= 70) return 'High';
    if (score >= 50) return 'Medium';
    return 'Low';
  }

  // ── API key management ────────────────────────────────────────────────────────
  async _loadApiKeys() {
    try {
      const keytar = require('keytar');
      const vtKey = await keytar.getPassword('sentinel-av', 'virustotal-api-key');
      const anthropicKey = await keytar.getPassword('sentinel-av', 'anthropic-api-key');
      if (vtKey) this._apiKeys.virusTotal = vtKey;
      if (anthropicKey) this._apiKeys.anthropic = anthropicKey;
    } catch (_) {
      // keytar not available — API features disabled
    }
  }

  // ── Status ────────────────────────────────────────────────────────────────────
  getStatus() {
    const stats = this.db.getStats();
    return {
      running: true,
      watcherActive: this.watcher?.isRunning || false,
      scanRunning: this._scanRunning,
      ...stats,
    };
  }

  cancelScan() {
    this._scanCancelRequested = true;
    return { cancelled: true };
  }

  shutdown() {
    if (this.watcher) this.watcher.stop();
    this.db.close();
  }
}

module.exports = { CoreEngine };
