import React, { useState, useEffect } from 'react';

const SEV_COLOR = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-blue-400',
};

export default function Quarantine({ onBack }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(new Set());
  const [actionLoading, setActionLoading] = useState(null);
  const [message, setMessage] = useState(null);

  const loadItems = async () => {
    setLoading(true);
    try {
      const data = await window.sentinelAPI?.invoke('quarantine:list');
      setItems(data || []);
    } catch (_) {
      setItems([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadItems(); }, []);

  const toggleSelect = (id) => {
    setSelected(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selected.size === items.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(items.map(i => i.id)));
    }
  };

  const handleRestore = async (id) => {
    setActionLoading(`restore-${id}`);
    try {
      const res = await window.sentinelAPI?.invoke('quarantine:restore', id);
      if (res?.success) {
        showMessage('success', 'File restored to original location.');
        await loadItems();
      } else {
        showMessage('error', res?.error || 'Restore failed.');
      }
    } finally {
      setActionLoading(null);
    }
  };

  const handleDelete = async (id) => {
    setActionLoading(`delete-${id}`);
    try {
      const res = await window.sentinelAPI?.invoke('quarantine:delete', id);
      if (res?.success) {
        showMessage('success', 'File permanently deleted.');
        await loadItems();
      } else {
        showMessage('error', res?.error || 'Delete failed.');
      }
    } finally {
      setActionLoading(null);
    }
  };

  const handleBulkDelete = async () => {
    if (selected.size === 0) return;
    setActionLoading('bulk-delete');
    try {
      for (const id of selected) {
        await window.sentinelAPI?.invoke('quarantine:delete', id);
      }
      showMessage('success', `${selected.size} file(s) permanently deleted.`);
      setSelected(new Set());
      await loadItems();
    } finally {
      setActionLoading(null);
    }
  };

  const showMessage = (type, text) => {
    setMessage({ type, text });
    setTimeout(() => setMessage(null), 3000);
  };

  const formatDate = (ts) => ts ? new Date(ts).toLocaleString() : 'N/A';

  return (
    <div className="page">
      <button className="back-btn" onClick={onBack}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
          <path d="M19 12H5M12 5l-7 7 7 7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        Back to Dashboard
      </button>

      <div className="page-header">
        <h1 className="page-title">Quarantine Manager</h1>
        <span className="page-subtitle">{items.length} file{items.length !== 1 ? 's' : ''} isolated</span>
      </div>

      {message && (
        <div className={`action-result ${message.type === 'success' ? 'result-success' : 'result-error'}`}>
          {message.text}
        </div>
      )}

      {/* Bulk actions */}
      {selected.size > 0 && (
        <div className="bulk-actions">
          <span className="bulk-count">{selected.size} selected</span>
          <button className="btn-danger-sm"
            onClick={handleBulkDelete} disabled={actionLoading === 'bulk-delete'}>
            {actionLoading === 'bulk-delete' ? 'Deleting...' : 'Delete Selected'}
          </button>
          <button className="btn-ghost-sm" onClick={() => setSelected(new Set())}>Deselect All</button>
        </div>
      )}

      {loading ? (
        <div className="loading-state">Loading quarantine...</div>
      ) : items.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" width="48" height="48">
              <path d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"
                strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <p className="empty-title">Quarantine is Empty</p>
          <p className="empty-sub">No threats have been isolated. Your system is clean.</p>
        </div>
      ) : (
        <div className="quarantine-table-wrap">
          <table className="quarantine-table">
            <thead>
              <tr>
                <th>
                  <input type="checkbox"
                    checked={selected.size === items.length && items.length > 0}
                    onChange={toggleAll}
                    className="row-checkbox"
                  />
                </th>
                <th>File Name</th>
                <th>Threat</th>
                <th>Severity</th>
                <th>Quarantined</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => {
                const fileName = (item.original_path || item.file_path || '').split(/[\\/]/).pop();
                return (
                  <tr key={item.id} className={selected.has(item.id) ? 'row-selected' : ''}>
                    <td>
                      <input type="checkbox" checked={selected.has(item.id)}
                        onChange={() => toggleSelect(item.id)} className="row-checkbox" />
                    </td>
                    <td>
                      <div className="file-cell">
                        <span className="file-name">{fileName}</span>
                        <span className="file-orig-path" title={item.original_path}>
                          {(item.original_path || '').replace(/[\\/][^\\/]+$/, '')}
                        </span>
                      </div>
                    </td>
                    <td className="threat-cell">{item.threat_name || 'Unknown'}</td>
                    <td>
                      <span className={`sev-badge ${SEV_COLOR[item.severity] || 'text-slate-400'}`}>
                        {item.severity || 'Unknown'}
                      </span>
                    </td>
                    <td className="date-cell">{formatDate(item.detected_at)}</td>
                    <td>
                      <div className="row-actions">
                        <button className="row-action-btn"
                          onClick={() => handleRestore(item.id)}
                          disabled={actionLoading === `restore-${item.id}`}>
                          {actionLoading === `restore-${item.id}` ? '...' : 'Restore'}
                        </button>
                        <button className="row-action-btn row-action-danger"
                          onClick={() => handleDelete(item.id)}
                          disabled={actionLoading === `delete-${item.id}`}>
                          {actionLoading === `delete-${item.id}` ? '...' : 'Delete'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
