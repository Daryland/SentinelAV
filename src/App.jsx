import React, { useState, useEffect, useCallback } from 'react';
import Dashboard from './components/Dashboard';
import ScanProgress from './components/ScanProgress';
import ThreatDetail from './components/ThreatDetail';
import Quarantine from './components/Quarantine';
import Settings from './components/Settings';
import { useRealTimeProtection } from './hooks/useRealTimeProtection';

const VIEWS = { DASHBOARD: 'dashboard', SCAN: 'scan', THREAT: 'threat', QUARANTINE: 'quarantine', SETTINGS: 'settings' };

export default function App() {
  const [view, setView] = useState(VIEWS.DASHBOARD);
  const [activeThreat, setActiveThreat] = useState(null);
  const [scanState, setScanState] = useState(null);
  const [activity, setActivity] = useState([]);
  const [engineStatus, setEngineStatus] = useState(null);
  const [ransomwareAlert, setRansomwareAlert] = useState(null);

  const { protectionEnabled, toggleProtection } = useRealTimeProtection();

  // Bootstrap engine status
  useEffect(() => {
    const api = window.sentinelAPI;
    if (!api) return;

    api.invoke('engine:status').then(setEngineStatus).catch(() => {});

    // Listen for real-time events
    const unsubScan = api.on('scan:progress', (data) => {
      setScanState(prev => ({ ...prev, ...data }));
      setView(VIEWS.SCAN);
    });

    const unsubComplete = api.on('scan:complete', (data) => {
      setScanState(prev => ({ ...prev, ...data, complete: true }));
    });

    const unsubThreat = api.on('threat:detected', (threat) => {
      const entry = {
        id: Date.now(),
        type: 'threat',
        message: `Threat detected: ${threat.threatName || 'Unknown'} — ${threat.filePath?.split(/[\\/]/).pop()}`,
        severity: threat.severity || 'High',
        timestamp: new Date().toISOString(),
        data: threat,
      };
      setActivity(prev => [entry, ...prev].slice(0, 200));
      setActiveThreat(threat);
      setView(VIEWS.THREAT);
    });

    const unsubActivity = api.on('activity:new', (entry) => {
      setActivity(prev => [{ ...entry, id: Date.now() }, ...prev].slice(0, 200));
    });

    const unsubRansomware = api.on('ransomware:alert', (data) => {
      setRansomwareAlert(data);
    });

    return () => {
      unsubScan(); unsubComplete(); unsubThreat(); unsubActivity(); unsubRansomware();
    };
  }, []);

  const startScan = useCallback(async (type, paths) => {
    setScanState({ filesScanned: 0, threatsFound: 0, complete: false, type });
    setView(VIEWS.SCAN);
    await window.sentinelAPI?.invoke('scan:start', { type, paths });
  }, []);

  const cancelScan = useCallback(async () => {
    await window.sentinelAPI?.invoke('scan:cancel');
    setView(VIEWS.DASHBOARD);
    setScanState(null);
  }, []);

  const navigate = useCallback((v) => {
    if (v !== VIEWS.SCAN) setScanState(null);
    setView(v);
  }, []);

  return (
    <div className="app-shell">
      {/* Ransomware Alert Banner */}
      {ransomwareAlert && (
        <RansomwareAlertBanner alert={ransomwareAlert} onDismiss={() => setRansomwareAlert(null)} />
      )}

      {/* Sidebar Navigation */}
      <nav className="sidebar">
        <div className="sidebar-logo">
          <ShieldIcon />
          <span className="sidebar-brand">Sentinel</span>
          <span className="sidebar-brand-sub">AV</span>
        </div>

        <div className="sidebar-nav">
          <NavItem icon="grid" label="Dashboard" active={view === VIEWS.DASHBOARD}
            onClick={() => navigate(VIEWS.DASHBOARD)} />
          <NavItem icon="shield" label="Quarantine" active={view === VIEWS.QUARANTINE}
            onClick={() => navigate(VIEWS.QUARANTINE)} />
          <NavItem icon="settings" label="Settings" active={view === VIEWS.SETTINGS}
            onClick={() => navigate(VIEWS.SETTINGS)} />
        </div>

        <div className="sidebar-footer">
          <div className={`protection-pill ${protectionEnabled ? 'pill-on' : 'pill-off'}`}
            onClick={toggleProtection}>
            <div className={`pill-dot ${protectionEnabled ? 'dot-on' : 'dot-off'}`} />
            {protectionEnabled ? 'Protected' : 'Disabled'}
          </div>
        </div>
      </nav>

      {/* Main Content */}
      <main className="main-content">
        {view === VIEWS.DASHBOARD && (
          <Dashboard
            engineStatus={engineStatus}
            activity={activity}
            protectionEnabled={protectionEnabled}
            onStartScan={startScan}
          />
        )}
        {view === VIEWS.SCAN && (
          <ScanProgress
            scanState={scanState}
            onCancel={cancelScan}
            onDone={() => navigate(VIEWS.DASHBOARD)}
          />
        )}
        {view === VIEWS.THREAT && activeThreat && (
          <ThreatDetail
            threat={activeThreat}
            onBack={() => navigate(VIEWS.DASHBOARD)}
            onQuarantined={() => navigate(VIEWS.DASHBOARD)}
          />
        )}
        {view === VIEWS.QUARANTINE && (
          <Quarantine onBack={() => navigate(VIEWS.DASHBOARD)} />
        )}
        {view === VIEWS.SETTINGS && (
          <Settings onBack={() => navigate(VIEWS.DASHBOARD)} />
        )}
      </main>
    </div>
  );
}

function NavItem({ icon, label, active, onClick }) {
  return (
    <button className={`nav-item ${active ? 'nav-item-active' : ''}`} onClick={onClick}>
      <NavIcon name={icon} />
      <span>{label}</span>
    </button>
  );
}

function NavIcon({ name }) {
  const icons = {
    grid: <path d="M3 3h7v7H3zM13 3h7v7h-7zM3 13h7v7H3zM13 13h7v7h-7z" />,
    shield: <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7L12 2z" />,
    settings: <><path d="M12 8a4 4 0 100 8 4 4 0 000-8z" /><path d="M12 2v2M12 20v2M4.22 4.22l1.41 1.41M18.36 18.36l1.42 1.42M2 12h2M20 12h2M4.22 19.78l1.41-1.41M18.36 5.64l1.42-1.42" /></>,
  };
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
      strokeLinecap="round" strokeLinejoin="round" width="20" height="20">
      {icons[name]}
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="28" height="28">
      <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7L12 2z"
        fill="#1A56DB" stroke="#0EA5E9" strokeWidth="1.5" />
      <path d="M9 12l2 2 4-4" stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function RansomwareAlertBanner({ alert, onDismiss }) {
  return (
    <div className="ransomware-banner">
      <div className="ransomware-banner-content">
        <svg viewBox="0 0 24 24" fill="currentColor" width="20" height="20">
          <path d="M12 2L1 21h22L12 2zm0 3.45L20.55 19H3.45L12 5.45zM11 10v4h2v-4h-2zm0 6v2h2v-2h-2z" />
        </svg>
        <strong>RANSOMWARE ALERT</strong>
        <span>Mass file modification detected in {alert.directory}</span>
        <span className="text-sm opacity-75">
          {alert.eventCount} files modified in {Math.round(alert.elapsedMs / 1000)}s
        </span>
      </div>
      <button onClick={onDismiss} className="ransomware-dismiss">Dismiss</button>
    </div>
  );
}
