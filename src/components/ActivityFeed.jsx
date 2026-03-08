import React from 'react';

const SEVERITY_CONFIG = {
  Critical: { bg: 'bg-red-500/10', text: 'text-red-400', border: 'border-red-500/30', dot: 'bg-red-500' },
  High:     { bg: 'bg-orange-500/10', text: 'text-orange-400', border: 'border-orange-500/30', dot: 'bg-orange-500' },
  Medium:   { bg: 'bg-amber-500/10', text: 'text-amber-400', border: 'border-amber-500/30', dot: 'bg-amber-400' },
  Low:      { bg: 'bg-blue-500/10', text: 'text-blue-400', border: 'border-blue-500/30', dot: 'bg-blue-400' },
  warning:  { bg: 'bg-amber-500/10', text: 'text-amber-400', border: 'border-amber-500/30', dot: 'bg-amber-400' },
  info:     { bg: 'bg-slate-700/40', text: 'text-slate-400', border: 'border-slate-600/30', dot: 'bg-slate-500' },
  threat:   { bg: 'bg-red-500/10', text: 'text-red-400', border: 'border-red-500/30', dot: 'bg-red-500' },
};

function formatTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default function ActivityFeed({ entries = [] }) {
  if (entries.length === 0) {
    return (
      <div className="activity-empty">
        <div className="activity-empty-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" width="36" height="36">
            <path d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
          </svg>
        </div>
        <p>No activity yet — Sentinel is watching silently.</p>
      </div>
    );
  }

  return (
    <div className="activity-feed">
      {entries.map((entry) => {
        const cfg = SEVERITY_CONFIG[entry.severity] || SEVERITY_CONFIG.info;
        return (
          <div key={entry.id || entry.timestamp} className={`activity-entry ${cfg.bg} ${cfg.border}`}>
            <div className={`activity-dot ${cfg.dot}`} />
            <div className="activity-body">
              <span className="activity-message">{entry.message}</span>
              {entry.filePath && (
                <span className="activity-filepath">
                  {entry.filePath.split(/[\\/]/).pop()}
                </span>
              )}
            </div>
            <div className="activity-meta">
              {entry.severity && entry.severity !== 'info' && (
                <span className={`severity-badge ${cfg.text}`}>{entry.severity}</span>
              )}
              <span className="activity-time">{formatTime(entry.timestamp)}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
