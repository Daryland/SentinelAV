import React, { useEffect, useState } from 'react';

export default function ScanProgress({ scanState, onCancel, onDone }) {
  const [elapsed, setElapsed] = useState(0);
  const [startTime] = useState(Date.now());

  useEffect(() => {
    const timer = setInterval(() => {
      setElapsed(Math.floor((Date.now() - startTime) / 1000));
    }, 1000);
    return () => clearInterval(timer);
  }, [startTime]);

  if (!scanState) return null;

  const { filesScanned = 0, threatsFound = 0, currentFile = '', complete = false, durationMs } = scanState;
  const progress = complete ? 100 : Math.min(95, filesScanned > 0 ? Math.log10(filesScanned + 1) * 30 : 0);

  const formatElapsed = (s) => {
    const m = Math.floor(s / 60);
    const sec = s % 60;
    return m > 0 ? `${m}m ${sec}s` : `${sec}s`;
  };

  const truncatePath = (p, maxLen = 60) => {
    if (!p || p.length <= maxLen) return p;
    const parts = p.split(/[\\/]/);
    return '…/' + parts.slice(-2).join('/');
  };

  return (
    <div className="scan-overlay">
      <div className="scan-card">
        {/* Status icon */}
        <div className="scan-icon-wrap">
          {complete ? (
            threatsFound > 0 ? <ThreatFoundIcon /> : <CleanIcon />
          ) : (
            <ScanningSpinner />
          )}
        </div>

        {/* Status text */}
        <h2 className="scan-status-title">
          {complete
            ? threatsFound > 0
              ? `${threatsFound} Threat${threatsFound > 1 ? 's' : ''} Found`
              : 'Scan Complete — All Clear'
            : 'Scanning...'}
        </h2>

        {/* Circular progress */}
        {!complete && (
          <div className="scan-progress-ring">
            <CircularProgress value={progress} />
            <div className="scan-progress-center">
              <span className="scan-progress-pct">{Math.round(progress)}%</span>
            </div>
          </div>
        )}

        {/* Current file */}
        {!complete && currentFile && (
          <div className="scan-current-file">
            <span className="scan-file-label">Scanning</span>
            <span className="scan-file-path" title={currentFile}>{truncatePath(currentFile)}</span>
          </div>
        )}

        {/* Stats */}
        <div className="scan-stats">
          <div className="scan-stat">
            <div className="scan-stat-value">{filesScanned.toLocaleString()}</div>
            <div className="scan-stat-label">Files Scanned</div>
          </div>
          <div className="scan-stat-divider" />
          <div className="scan-stat">
            <div className={`scan-stat-value ${threatsFound > 0 ? 'text-red-400' : 'text-green-400'}`}>
              {threatsFound}
            </div>
            <div className="scan-stat-label">Threats Found</div>
          </div>
          <div className="scan-stat-divider" />
          <div className="scan-stat">
            <div className="scan-stat-value">{formatElapsed(durationMs ? Math.floor(durationMs / 1000) : elapsed)}</div>
            <div className="scan-stat-label">Duration</div>
          </div>
        </div>

        {/* Action buttons */}
        <div className="scan-actions">
          {complete ? (
            <button className="btn-primary" onClick={onDone}>Back to Dashboard</button>
          ) : (
            <button className="btn-ghost" onClick={onCancel}>Cancel Scan</button>
          )}
        </div>
      </div>
    </div>
  );
}

function CircularProgress({ value }) {
  const r = 54;
  const circ = 2 * Math.PI * r;
  const offset = circ - (value / 100) * circ;

  return (
    <svg viewBox="0 0 120 120" width="120" height="120" className="scan-ring-svg">
      <circle cx="60" cy="60" r={r} fill="none" stroke="#1E2D40" strokeWidth="8" />
      <circle cx="60" cy="60" r={r} fill="none" stroke="#1A56DB" strokeWidth="8"
        strokeDasharray={circ} strokeDashoffset={offset}
        strokeLinecap="round" transform="rotate(-90 60 60)"
        style={{ transition: 'stroke-dashoffset 0.5s ease' }} />
    </svg>
  );
}

function ScanningSpinner() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="56" height="56" className="animate-spin-slow">
      <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"
        stroke="#1A56DB" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

function CleanIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="56" height="56">
      <circle cx="12" cy="12" r="10" fill="rgba(16,185,129,0.15)" stroke="#10B981" strokeWidth="2" />
      <path d="M7 12l3.5 3.5L17 8" stroke="#10B981" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ThreatFoundIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" width="56" height="56">
      <circle cx="12" cy="12" r="10" fill="rgba(239,68,68,0.15)" stroke="#EF4444" strokeWidth="2" />
      <path d="M12 7v5M12 16v1" stroke="#EF4444" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}
