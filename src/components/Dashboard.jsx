import React, { useState, useEffect } from 'react';
import ActivityFeed from './ActivityFeed';

export default function Dashboard({ engineStatus, activity, protectionEnabled, onStartScan }) {
  const [stats, setStats] = useState({
    filesScannedToday: 0,
    threatsBlocked: 0,
    lastScanTime: null,
    dbVersion: 'v1.0',
  });
  const [modules, setModules] = useState({
    realtime: true,
    downloadGuard: true,
    ransomwareGuard: true,
    networkMonitor: false,
    browserShield: false,
  });
  const [scanLoading, setScanLoading] = useState(null);

  useEffect(() => {
    if (engineStatus) {
      setStats(prev => ({ ...prev, ...engineStatus }));
    }
  }, [engineStatus]);

  const handleScan = async (type) => {
    if (!window.sentinelAPI) return;
    setScanLoading(type);

    try {
      if (type === 'file') {
        const result = await window.sentinelAPI.invoke('dialog:open-file');
        if (!result.canceled && result.filePaths.length > 0) {
          onStartScan('file', result.filePaths);
        }
      } else if (type === 'folder') {
        const result = await window.sentinelAPI.invoke('dialog:open-directory');
        if (!result.canceled && result.filePaths.length > 0) {
          onStartScan('folder', result.filePaths);
        }
      } else {
        onStartScan(type, []);
      }
    } finally {
      setScanLoading(null);
    }
  };

  const formatLastScan = (ts) => {
    if (!ts) return 'Never';
    const d = new Date(ts);
    const now = new Date();
    const diff = Math.floor((now - d) / 1000);
    if (diff < 60) return 'Just now';
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return d.toLocaleDateString();
  };

  return (
    <div className="page">
      {/* Page header */}
      <div className="page-header">
        <h1 className="page-title">Dashboard</h1>
        <span className="page-subtitle">System Security Overview</span>
      </div>

      {/* Status hero */}
      <div className={`status-hero ${protectionEnabled ? 'status-protected' : 'status-disabled'}`}>
        <div className="status-icon-wrap">
          {protectionEnabled ? <ProtectedIcon /> : <DisabledIcon />}
        </div>
        <div>
          <div className="status-label">
            {protectionEnabled ? 'Protected' : 'Protection Disabled'}
          </div>
          <div className="status-sublabel">
            {protectionEnabled
              ? 'All systems active. Your device is monitored in real-time.'
              : 'Real-time protection is off. Enable it in the sidebar.'}
          </div>
        </div>
      </div>

      {/* Stats row */}
      <div className="stats-row">
        <StatCard label="Files Scanned Today" value={stats.filesScannedToday.toLocaleString()} icon="scan" color="blue" />
        <StatCard label="Threats Blocked" value={stats.threatsBlocked.toLocaleString()} icon="block" color="red" />
        <StatCard label="Last Scan" value={formatLastScan(stats.lastScanTime)} icon="clock" color="teal" />
        <StatCard label="DB Version" value={stats.dbVersion} icon="db" color="slate" />
      </div>

      {/* Quick actions */}
      <div className="section">
        <h2 className="section-title">Quick Scan</h2>
        <div className="quick-actions">
          <ScanButton label="Scan Now" sub="Downloads folder" icon="download"
            loading={scanLoading === 'downloads'} onClick={() => handleScan('downloads')} primary />
          <ScanButton label="Scan File" sub="Single file check" icon="file"
            loading={scanLoading === 'file'} onClick={() => handleScan('file')} />
          <ScanButton label="Scan Folder" sub="Choose directory" icon="folder"
            loading={scanLoading === 'folder'} onClick={() => handleScan('folder')} />
          <ScanButton label="Full System" sub="Complete scan" icon="system"
            loading={scanLoading === 'system'} onClick={() => handleScan('system')} />
        </div>
      </div>

      {/* Protection modules */}
      <div className="section">
        <h2 className="section-title">Protection Modules</h2>
        <div className="modules-grid">
          <ModuleCard
            title="Real-time Protection"
            desc="Monitors file system activity continuously"
            enabled={modules.realtime}
            status={modules.realtime ? 'Active' : 'Disabled'}
            onChange={(v) => setModules(prev => ({ ...prev, realtime: v }))}
          />
          <ModuleCard
            title="Download Guard"
            desc="Scans files as they arrive in Downloads"
            enabled={modules.downloadGuard}
            status={modules.downloadGuard ? 'Active' : 'Disabled'}
            onChange={(v) => setModules(prev => ({ ...prev, downloadGuard: v }))}
          />
          <ModuleCard
            title="Ransomware Guard"
            desc="Detects mass file encryption attempts"
            enabled={modules.ransomwareGuard}
            status={modules.ransomwareGuard ? 'Active' : 'Disabled'}
            onChange={(v) => setModules(prev => ({ ...prev, ransomwareGuard: v }))}
          />
          <ModuleCard
            title="Network Monitor"
            desc="Tracks suspicious outbound connections"
            enabled={modules.networkMonitor}
            status="Coming in v2.0"
            disabled
            onChange={() => {}}
          />
          <ModuleCard
            title="Browser Shield"
            desc="Protects downloads from the browser"
            enabled={modules.browserShield}
            status="Coming in v2.5"
            disabled
            onChange={() => {}}
          />
        </div>
      </div>

      {/* Activity feed */}
      <div className="section">
        <h2 className="section-title">Recent Activity</h2>
        <ActivityFeed entries={activity} />
      </div>
    </div>
  );
}

function StatCard({ label, value, color }) {
  return (
    <div className="stat-card">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function ScanButton({ label, sub, loading, onClick, primary }) {
  return (
    <button className={`scan-btn ${primary ? 'scan-btn-primary' : 'scan-btn-secondary'}`}
      onClick={onClick} disabled={loading}>
      {loading ? (
        <div className="btn-spinner" />
      ) : null}
      <div className="scan-btn-text">
        <span className="scan-btn-label">{label}</span>
        <span className="scan-btn-sub">{sub}</span>
      </div>
    </button>
  );
}

function ModuleCard({ title, desc, enabled, status, disabled, onChange }) {
  return (
    <div className={`module-card ${disabled ? 'module-disabled' : ''}`}>
      <div className="module-info">
        <div className="module-title">{title}</div>
        <div className="module-desc">{desc}</div>
        <div className={`module-status ${enabled && !disabled ? 'status-active' : 'status-inactive'}`}>
          {status}
        </div>
      </div>
      <label className={`toggle ${disabled ? 'toggle-disabled' : ''}`}>
        <input type="checkbox" checked={enabled && !disabled} disabled={disabled}
          onChange={(e) => onChange(e.target.checked)} />
        <span className="toggle-track">
          <span className="toggle-thumb" />
        </span>
      </label>
    </div>
  );
}

function ProtectedIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="40" height="40">
      <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7L12 2z"
        fill="rgba(16,185,129,0.2)" stroke="#10B981" strokeWidth="2" />
      <path d="M9 12l2 2 4-4" stroke="#10B981" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function DisabledIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="40" height="40">
      <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7L12 2z"
        fill="rgba(107,114,128,0.2)" stroke="#6B7280" strokeWidth="2" />
      <path d="M15 9l-6 6M9 9l6 6" stroke="#6B7280" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}
