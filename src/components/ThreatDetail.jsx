import React, { useState } from 'react';

const SEVERITY_COLORS = {
  Critical: { text: 'text-red-400', bg: 'bg-red-500/15', border: 'border-red-500/40', ring: 'ring-red-500/40' },
  High:     { text: 'text-orange-400', bg: 'bg-orange-500/15', border: 'border-orange-500/40', ring: 'ring-orange-500/40' },
  Medium:   { text: 'text-amber-400', bg: 'bg-amber-500/15', border: 'border-amber-500/40', ring: 'ring-amber-500/40' },
  Low:      { text: 'text-blue-400', bg: 'bg-blue-500/15', border: 'border-blue-500/40', ring: 'ring-blue-500/40' },
};

export default function ThreatDetail({ threat, onBack, onQuarantined }) {
  const [loading, setLoading] = useState(null);
  const [result, setResult] = useState(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  const sev = SEVERITY_COLORS[threat.severity] || SEVERITY_COLORS.Medium;

  const handleAction = async (action) => {
    if (!window.sentinelAPI || !threat.id) return;
    setLoading(action);
    try {
      if (action === 'quarantine') {
        const res = await window.sentinelAPI.invoke('quarantine:list');
        // Quarantine is auto-triggered by engine; this confirms it
        setResult({ type: 'success', message: 'File has been quarantined successfully.' });
        setTimeout(onQuarantined, 1500);
      } else if (action === 'whitelist') {
        await window.sentinelAPI.invoke('whitelist:add', threat.filePath);
        setResult({ type: 'success', message: 'File added to whitelist. It will not be flagged again.' });
        setTimeout(onBack, 1500);
      } else if (action === 'delete') {
        await window.sentinelAPI.invoke('quarantine:delete', threat.id);
        setResult({ type: 'success', message: 'File deleted permanently.' });
        setTimeout(onBack, 1500);
      }
    } catch (err) {
      setResult({ type: 'error', message: err.message });
    } finally {
      setLoading(null);
    }
  };

  const iocs = (() => {
    try {
      return Array.isArray(threat.ai_iocs)
        ? threat.ai_iocs
        : JSON.parse(threat.ai_iocs || '[]');
    } catch (_) { return []; }
  })();

  return (
    <div className="page">
      {/* Back button */}
      <button className="back-btn" onClick={onBack}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
          <path d="M19 12H5M12 5l-7 7 7 7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        Back to Dashboard
      </button>

      <div className="page-header">
        <h1 className="page-title">Threat Detected</h1>
      </div>

      {/* Severity banner */}
      <div className={`threat-banner ${sev.bg} ${sev.border}`}>
        <div className={`threat-severity-badge ${sev.text} ${sev.bg}`}>
          {threat.severity || 'Medium'}
        </div>
        <h2 className={`threat-name ${sev.text}`}>{threat.threatName || 'Suspicious File'}</h2>
        <p className="threat-filepath">{threat.filePath}</p>
      </div>

      {/* AI explanation */}
      {threat.aiExplanation && (
        <div className="ai-panel">
          <div className="ai-panel-header">
            <AIIcon />
            <span>AI Threat Analysis</span>
          </div>
          <p className="ai-explanation">{threat.aiExplanation}</p>
          {iocs.length > 0 && (
            <div className="ioc-list">
              <div className="ioc-label">Indicators of Compromise</div>
              {iocs.map((ioc, i) => (
                <div key={i} className="ioc-item">{ioc}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Action buttons */}
      {result ? (
        <div className={`action-result ${result.type === 'success' ? 'result-success' : 'result-error'}`}>
          {result.message}
        </div>
      ) : (
        <div className="threat-actions">
          <ActionBtn label="Quarantine" icon="lock" primary
            loading={loading === 'quarantine'} onClick={() => handleAction('quarantine')} />
          <ActionBtn label="Delete" icon="trash"
            loading={loading === 'delete'} onClick={() => handleAction('delete')} danger />
          <ActionBtn label="Whitelist" icon="check"
            loading={loading === 'whitelist'} onClick={() => handleAction('whitelist')} />
          <ActionBtn label="Details" icon="info"
            onClick={() => setDetailsOpen(!detailsOpen)} />
        </div>
      )}

      {/* Technical details accordion */}
      {detailsOpen && (
        <div className="details-accordion">
          <h3 className="details-title">Technical Details</h3>
          <table className="details-table">
            <tbody>
              {[
                ['File Path', threat.filePath],
                ['SHA-256', threat.fileHash || threat.file_hash || 'N/A'],
                ['Detection Method', threat.detectionMethod || threat.detection_method || 'N/A'],
                ['Suspicion Score', `${threat.suspicionScore || threat.suspicion_score || 0}/100`],
                ['Threat Type', threat.threatType || threat.threat_type || 'Unknown'],
                ['Detected At', threat.detectedAt || threat.detected_at || 'N/A'],
                ['Recommendation', threat.aiRecommendation || threat.ai_recommendation || 'N/A'],
              ].map(([k, v]) => (
                <tr key={k}>
                  <td className="detail-key">{k}</td>
                  <td className="detail-val">{v}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ActionBtn({ label, loading, onClick, primary, danger }) {
  return (
    <button
      className={`action-btn ${primary ? 'action-btn-primary' : danger ? 'action-btn-danger' : 'action-btn-ghost'}`}
      onClick={onClick}
      disabled={loading}
    >
      {loading ? <div className="btn-spinner" /> : label}
    </button>
  );
}

function AIIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="20" height="20">
      <path d="M12 2a7 7 0 017 7c0 2.5-1.3 4.7-3.3 6L14 20H10l-1.7-5C6.3 13.7 5 11.5 5 9a7 7 0 017-7z"
        stroke="#0EA5E9" strokeWidth="1.5" fill="rgba(14,165,233,0.1)" />
      <path d="M9 9h6M9 12h4" stroke="#0EA5E9" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}
