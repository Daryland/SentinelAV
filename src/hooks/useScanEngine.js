import { useState, useCallback } from 'react';

export function useScanEngine() {
  const [scanState, setScanState] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  const startScan = useCallback(async (type, paths = []) => {
    if (isScanning) return;
    setIsScanning(true);
    setScanState({ type, filesScanned: 0, threatsFound: 0, complete: false });

    try {
      await window.sentinelAPI?.invoke('scan:start', { type, paths });
    } catch (err) {
      setScanState(prev => ({ ...prev, error: err.message }));
    }
  }, [isScanning]);

  const cancelScan = useCallback(async () => {
    await window.sentinelAPI?.invoke('scan:cancel');
    setIsScanning(false);
    setScanState(null);
  }, []);

  const onProgress = useCallback((data) => {
    setScanState(prev => ({ ...prev, ...data }));
  }, []);

  const onComplete = useCallback((data) => {
    setIsScanning(false);
    setScanState(prev => ({ ...prev, ...data, complete: true }));
  }, []);

  return { scanState, isScanning, startScan, cancelScan, onProgress, onComplete };
}
