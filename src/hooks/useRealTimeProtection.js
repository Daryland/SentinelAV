import { useState, useEffect, useCallback } from 'react';

export function useRealTimeProtection() {
  const [protectionEnabled, setProtectionEnabled] = useState(true);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const init = async () => {
      try {
        const status = await window.sentinelAPI?.invoke('engine:status');
        if (status) {
          setProtectionEnabled(status.watcherActive ?? true);
        }
      } catch (_) {}
    };
    init();
  }, []);

  const toggleProtection = useCallback(async () => {
    if (loading) return;
    setLoading(true);
    const next = !protectionEnabled;
    try {
      await window.sentinelAPI?.invoke('protection:toggle', next);
      setProtectionEnabled(next);
    } catch (_) {
      // Revert on error
    } finally {
      setLoading(false);
    }
  }, [protectionEnabled, loading]);

  return { protectionEnabled, toggleProtection, loading };
}
