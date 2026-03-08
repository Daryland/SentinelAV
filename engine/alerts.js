'use strict';

const EventEmitter = require('events');

class AlertSystem extends EventEmitter {
  constructor(db) {
    super();
    this.db = db;
  }

  // Emit a threat detected alert
  threat(threat) {
    const entry = {
      type: 'threat',
      message: `Threat detected: ${threat.threatName || 'Unknown'} in ${threat.filePath}`,
      severity: threat.severity || 'High',
      filePath: threat.filePath,
      data: threat,
      timestamp: new Date().toISOString(),
    };
    this.db.logActivity('threat', entry.message, entry.severity, threat.filePath, threat);
    this.emit('threat:detected', threat);
    this.emit('activity', entry);
  }

  // Emit a ransomware alert
  ransomware(data) {
    const entry = {
      type: 'ransomware',
      message: `RANSOMWARE ALERT: Mass file modification detected in ${data.directory}`,
      severity: 'Critical',
      data,
      timestamp: new Date().toISOString(),
    };
    this.db.logActivity('ransomware', entry.message, 'Critical', data.directory, data);
    this.emit('ransomware:alert', data);
    this.emit('activity', entry);
  }

  // Emit a scan status update
  scanProgress(data) {
    this.emit('scan:progress', data);
  }

  scanComplete(data) {
    const entry = {
      type: 'scan_complete',
      message: `Scan complete: ${data.filesScanned} files scanned, ${data.threatsFound} threats found`,
      severity: data.threatsFound > 0 ? 'warning' : 'info',
      timestamp: new Date().toISOString(),
    };
    this.db.logActivity('scan', entry.message, entry.severity, null, data);
    this.emit('scan:complete', data);
    this.emit('activity', entry);
  }

  // Emit info activity entry
  info(message, filePath = null, metadata = null) {
    const entry = {
      type: 'info',
      message,
      severity: 'info',
      filePath,
      timestamp: new Date().toISOString(),
    };
    this.db.logActivity('info', message, 'info', filePath, metadata);
    this.emit('activity', entry);
  }

  warn(message, filePath = null, metadata = null) {
    const entry = {
      type: 'warning',
      message,
      severity: 'warning',
      filePath,
      timestamp: new Date().toISOString(),
    };
    this.db.logActivity('warning', message, 'warning', filePath, metadata);
    this.emit('activity', entry);
  }
}

module.exports = { AlertSystem };
