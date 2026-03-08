'use strict';

const chokidar = require('chokidar');
const path = require('path');
const os = require('os');
const fs = require('fs');
const EventEmitter = require('events');

// Default high-priority watch paths
function getDefaultWatchPaths() {
  const home = os.homedir();
  const paths = [
    path.join(home, 'Downloads'),
    os.tmpdir(),
  ];

  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA;
    if (localAppData) paths.push(path.join(localAppData, 'Temp'));
    paths.push('C:\\Windows\\Temp');
  } else if (process.platform === 'darwin') {
    paths.push('/private/tmp');
    paths.push(path.join(home, 'Library', 'Caches'));
  }

  return paths.filter(p => {
    try { fs.accessSync(p); return true; } catch (_) { return false; }
  });
}

class FileWatcher extends EventEmitter {
  constructor(options = {}) {
    super();
    this.watchPaths = [...getDefaultWatchPaths(), ...(options.extraPaths || [])];
    this.ignorePaths = new Set(options.ignorePaths || []);
    this._watcher = null;
    this._running = false;

    // Debounce map for rapid sequential writes (ransomware detection window)
    // Map: filePath -> timeout
    this._pendingFiles = new Map();
    this.DEBOUNCE_MS = 500;
  }

  start() {
    if (this._running) return;

    const watchablePaths = this.watchPaths.filter(p => {
      try { fs.accessSync(p); return true; } catch (_) { return false; }
    });

    if (watchablePaths.length === 0) {
      this.emit('error', new Error('No watchable paths found'));
      return;
    }

    this._watcher = chokidar.watch(watchablePaths, {
      persistent: true,
      ignoreInitial: true,
      usePolling: false,
      awaitWriteFinish: { stabilityThreshold: 300, pollInterval: 100 },
      ignored: (filePath) => this._shouldIgnore(filePath),
      depth: 5,
    });

    this._watcher.on('add', (filePath) => this._onFileEvent('add', filePath));
    this._watcher.on('change', (filePath) => this._onFileEvent('change', filePath));
    this._watcher.on('error', (err) => this.emit('error', err));

    this._running = true;
    this.emit('started', { paths: watchablePaths });
  }

  stop() {
    if (this._watcher) {
      this._watcher.close();
      this._watcher = null;
    }
    this._running = false;
    this._pendingFiles.clear();
    this.emit('stopped');
  }

  addPath(watchPath) {
    this.watchPaths.push(watchPath);
    if (this._watcher && this._running) {
      try {
        this._watcher.add(watchPath);
      } catch (_) {}
    }
  }

  removePath(watchPath) {
    this.watchPaths = this.watchPaths.filter(p => p !== watchPath);
    if (this._watcher) {
      try {
        this._watcher.unwatch(watchPath);
      } catch (_) {}
    }
  }

  addIgnore(ignorePath) {
    this.ignorePaths.add(ignorePath);
  }

  _shouldIgnore(filePath) {
    const normalized = filePath.replace(/\\/g, '/').toLowerCase();

    // Ignore own quarantine directory and app directory
    if (this.ignorePaths.size > 0) {
      for (const ignore of this.ignorePaths) {
        const norm = ignore.replace(/\\/g, '/').toLowerCase();
        if (normalized.startsWith(norm)) return true;
      }
    }

    // Ignore system/hidden files
    const basename = path.basename(filePath);
    if (basename.startsWith('.')) return true;

    // Ignore common non-threat extensions (large media, already-compiled, etc.)
    const ext = path.extname(filePath).toLowerCase();
    const safeExts = new Set([
      '.mp4', '.mkv', '.avi', '.mov', '.mp3', '.wav', '.flac',
      '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg',
      '.txt', '.log', '.db', '.sqlite', '.ldb',
    ]);
    if (safeExts.has(ext)) return false; // Don't skip these — still check them

    return false;
  }

  _onFileEvent(eventType, filePath) {
    // Debounce: cancel any existing pending scan for this path
    if (this._pendingFiles.has(filePath)) {
      clearTimeout(this._pendingFiles.get(filePath));
    }

    const timer = setTimeout(() => {
      this._pendingFiles.delete(filePath);
      this.emit('file', { eventType, filePath, timestamp: Date.now() });
    }, this.DEBOUNCE_MS);

    this._pendingFiles.set(filePath, timer);
  }

  get isRunning() {
    return this._running;
  }
}

module.exports = { FileWatcher, getDefaultWatchPaths };
