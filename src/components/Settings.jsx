import React, { useState, useEffect } from 'react';

export default function Settings({ onBack }) {
  const [settings, setSettings] = useState(null);
  const [apiKey, setApiKey] = useState('');
  const [vtKey, setVtKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);
  const [newPath, setNewPath] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        const s = await window.sentinelAPI?.invoke('settings:get');
        setSettings(s);
        const ak = await window.sentinelAPI?.invoke('keychain:get', { service: 'sentinel-av', account: 'anthropic-api-key' });
        if (ak?.password) setApiKey('••••••••••••••••••••••' + ak.password.slice(-4));
        const vk = await window.sentinelAPI?.invoke('keychain:get', { service: 'sentinel-av', account: 'virustotal-api-key' });
        if (vk?.password) setVtKey('••••••••••••••••••••••' + vk.password.slice(-4));
      } catch (_) {}
    };
    load();
  }, []);

  const update = (key, value) => {
    setSettings(prev => ({ ...prev, [key]: value }));
  };

  const updateNested = (parent, key, value) => {
    setSettings(prev => ({ ...prev, [parent]: { ...prev[parent], [key]: value } }));
  };

  const save = async () => {
    setSaving(true);
    try {
      await window.sentinelAPI?.invoke('settings:set', settings);
      showMessage('success', 'Settings saved.');
    } catch (err) {
      showMessage('error', 'Failed to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const saveApiKey = async (service, account, value) => {
    if (value.includes('•')) return; // Don't save masked value
    try {
      await window.sentinelAPI?.invoke('keychain:set', { service, account, password: value });
      showMessage('success', 'API key saved securely.');
    } catch (err) {
      showMessage('error', 'Failed to save API key.');
    }
  };

  const addWatchPath = async () => {
    if (!newPath.trim()) return;
    const result = await window.sentinelAPI?.invoke('dialog:open-directory');
    if (!result?.canceled && result?.filePaths?.[0]) {
      const path = result.filePaths[0];
      setSettings(prev => ({
        ...prev,
        watchedPaths: [...(prev.watchedPaths || []), path],
      }));
      setNewPath('');
    }
  };

  const removeWatchPath = (idx) => {
    setSettings(prev => ({
      ...prev,
      watchedPaths: prev.watchedPaths.filter((_, i) => i !== idx),
    }));
  };

  const showMessage = (type, text) => {
    setMessage({ type, text });
    setTimeout(() => setMessage(null), 3000);
  };

  if (!settings) {
    return <div className="page"><div className="loading-state">Loading settings...</div></div>;
  }

  return (
    <div className="page">
      <button className="back-btn" onClick={onBack}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
          <path d="M19 12H5M12 5l-7 7 7 7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        Back to Dashboard
      </button>

      <div className="page-header">
        <h1 className="page-title">Settings</h1>
      </div>

      {message && (
        <div className={`action-result ${message.type === 'success' ? 'result-success' : 'result-error'}`}>
          {message.text}
        </div>
      )}

      {/* Protection */}
      <SettingsSection title="Protection">
        <SettingToggle label="Real-time Protection"
          desc="Automatically scan files as they are created or modified"
          checked={settings.realTimeProtection}
          onChange={(v) => update('realTimeProtection', v)} />
        <SettingToggle label="AI-Powered Analysis"
          desc="Use Claude AI to analyze suspicious files and generate plain-English threat reports"
          checked={settings.aiAnalysis}
          onChange={(v) => update('aiAnalysis', v)} />
        <SettingToggle label="VirusTotal Lookups"
          desc="Check file hashes against VirusTotal's database (requires API key)"
          checked={settings.virusTotalEnabled}
          onChange={(v) => update('virusTotalEnabled', v)} />
      </SettingsSection>

      {/* Watched Paths */}
      <SettingsSection title="Watched Folders">
        <p className="setting-desc">Downloads, Temp, and system paths are monitored by default. Add custom paths below.</p>
        <div className="path-list">
          {(settings.watchedPaths || []).map((p, i) => (
            <div key={i} className="path-item">
              <span className="path-text">{p}</span>
              <button className="path-remove" onClick={() => removeWatchPath(i)}>Remove</button>
            </div>
          ))}
        </div>
        <button className="btn-ghost-sm" onClick={addWatchPath}>+ Add Folder</button>
      </SettingsSection>

      {/* API Keys */}
      <SettingsSection title="API Keys">
        <div className="api-key-row">
          <label className="api-key-label">Anthropic API Key</label>
          <p className="setting-desc">Required for AI threat analysis. Stored securely in OS keychain.</p>
          <div className="api-key-input-row">
            <input
              type="password"
              className="api-key-input"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="sk-ant-..."
            />
            <button className="btn-ghost-sm"
              onClick={() => saveApiKey('sentinel-av', 'anthropic-api-key', apiKey)}>
              Save
            </button>
          </div>
        </div>
        <div className="api-key-row">
          <label className="api-key-label">VirusTotal API Key</label>
          <p className="setting-desc">For cloud hash lookups. Free tier: 4 lookups/min.</p>
          <div className="api-key-input-row">
            <input
              type="password"
              className="api-key-input"
              value={vtKey}
              onChange={(e) => setVtKey(e.target.value)}
              placeholder="Enter VirusTotal API key..."
            />
            <button className="btn-ghost-sm"
              onClick={() => saveApiKey('sentinel-av', 'virustotal-api-key', vtKey)}>
              Save
            </button>
          </div>
        </div>
      </SettingsSection>

      {/* Notifications */}
      <SettingsSection title="Notifications">
        <SettingToggle label="Sound Alerts" desc="Play a sound when a threat is detected"
          checked={settings.notifications?.sound}
          onChange={(v) => updateNested('notifications', 'sound', v)} />
        <SettingToggle label="System Tray Notifications" desc="Show OS notifications for threats"
          checked={settings.notifications?.tray}
          onChange={(v) => updateNested('notifications', 'tray', v)} />
        <SettingToggle label="In-App Popups" desc="Bring the window to focus on critical threats"
          checked={settings.notifications?.popup}
          onChange={(v) => updateNested('notifications', 'popup', v)} />
      </SettingsSection>

      {/* Scheduled Scans */}
      <SettingsSection title="Scheduled Scans">
        <SettingToggle label="Enable Scheduled Scans" desc="Run automatic scans on a schedule"
          checked={settings.scheduledScan?.enabled}
          onChange={(v) => updateNested('scheduledScan', 'enabled', v)} />
        {settings.scheduledScan?.enabled && (
          <div className="schedule-row">
            <label className="setting-label">Frequency</label>
            <select className="setting-select"
              value={settings.scheduledScan?.frequency}
              onChange={(e) => updateNested('scheduledScan', 'frequency', e.target.value)}>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
            <label className="setting-label" style={{ marginLeft: '1rem' }}>Time</label>
            <input type="time" className="setting-input"
              value={settings.scheduledScan?.time || '03:00'}
              onChange={(e) => updateNested('scheduledScan', 'time', e.target.value)} />
          </div>
        )}
      </SettingsSection>

      {/* Signature Updates */}
      <SettingsSection title="Signature Database">
        <div className="setting-row">
          <div>
            <div className="setting-label">Update Frequency</div>
            <div className="setting-desc">How often to pull new threat signatures</div>
          </div>
          <select className="setting-select"
            value={settings.signatureUpdateFrequency}
            onChange={(e) => update('signatureUpdateFrequency', e.target.value)}>
            <option value="hourly">Hourly</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </select>
        </div>
      </SettingsSection>

      {/* Save button */}
      <div className="settings-save-row">
        <button className="btn-primary" onClick={save} disabled={saving}>
          {saving ? 'Saving...' : 'Save Settings'}
        </button>
      </div>
    </div>
  );
}

function SettingsSection({ title, children }) {
  return (
    <div className="settings-section">
      <h2 className="settings-section-title">{title}</h2>
      <div className="settings-section-body">{children}</div>
    </div>
  );
}

function SettingToggle({ label, desc, checked, onChange }) {
  return (
    <div className="setting-row">
      <div>
        <div className="setting-label">{label}</div>
        <div className="setting-desc">{desc}</div>
      </div>
      <label className="toggle">
        <input type="checkbox" checked={!!checked} onChange={(e) => onChange(e.target.checked)} />
        <span className="toggle-track">
          <span className="toggle-thumb" />
        </span>
      </label>
    </div>
  );
}
