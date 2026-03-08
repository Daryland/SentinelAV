'use strict';

const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage, dialog, shell, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const { autoUpdater } = require('electron-updater');

// Engine imports — loaded after app ready to avoid main thread blocking
let coreEngine = null;
let tray = null;
let mainWindow = null;
let isQuitting = false;

// ── App single-instance lock ──────────────────────────────────────────────────
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

// ── Window creation ───────────────────────────────────────────────────────────
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: '#0F1B2D',
    titleBarStyle: 'hiddenInset',
    frame: process.platform !== 'win32',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
    show: false,
  });

  // Load renderer
  const rendererPath = path.join(__dirname, '..', 'dist', 'renderer.js');
  const htmlPath = path.join(__dirname, 'index.html');
  mainWindow.loadFile(htmlPath);

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });
}

// ── System Tray ───────────────────────────────────────────────────────────────
function createTray() {
  const iconPath = path.join(__dirname, '..', 'assets', 'tray-icon.png');
  const icon = fs.existsSync(iconPath)
    ? nativeImage.createFromPath(iconPath)
    : nativeImage.createEmpty();

  tray = new Tray(icon);
  tray.setToolTip('Sentinel AV — Protected');
  updateTrayMenu('protected');

  tray.on('click', () => {
    if (mainWindow.isVisible()) {
      mainWindow.hide();
    } else {
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function updateTrayMenu(status) {
  const statusLabel = {
    protected: '✓ Protected',
    threat: '⚠ Threat Detected',
    scanning: '⟳ Scanning...',
    disabled: '○ Protection Disabled',
  }[status] || '? Unknown';

  const contextMenu = Menu.buildFromTemplate([
    { label: `Sentinel AV — ${statusLabel}`, enabled: false },
    { type: 'separator' },
    {
      label: 'Open Dashboard',
      click: () => { mainWindow.show(); mainWindow.focus(); },
    },
    {
      label: 'Scan Downloads Now',
      click: () => { ipcMain.emit('scan-downloads-request'); },
    },
    { type: 'separator' },
    {
      label: 'Quit Sentinel AV',
      click: () => { isQuitting = true; app.quit(); },
    },
  ]);

  tray.setContextMenu(contextMenu);
}

// ── IPC Handlers ──────────────────────────────────────────────────────────────
function registerIpcHandlers() {
  // Engine status
  ipcMain.handle('engine:status', async () => {
    if (!coreEngine) return { running: false };
    return coreEngine.getStatus();
  });

  // Start scan
  ipcMain.handle('scan:start', async (event, { type, paths }) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    return coreEngine.startScan(type, paths);
  });

  // Cancel scan
  ipcMain.handle('scan:cancel', async () => {
    if (!coreEngine) return;
    return coreEngine.cancelScan();
  });

  // Get scan history
  ipcMain.handle('db:scan-history', async (event, limit = 100) => {
    if (!coreEngine) return [];
    return coreEngine.db.getScanHistory(limit);
  });

  // Get threats
  ipcMain.handle('db:threats', async (event, limit = 200) => {
    if (!coreEngine) return [];
    return coreEngine.db.getThreats(limit);
  });

  // Quarantine actions
  ipcMain.handle('quarantine:list', async () => {
    if (!coreEngine) return [];
    return coreEngine.quarantine.listQuarantined();
  });

  ipcMain.handle('quarantine:restore', async (event, id) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    return coreEngine.quarantine.restore(id);
  });

  ipcMain.handle('quarantine:delete', async (event, id) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    return coreEngine.quarantine.deletePermanently(id);
  });

  // Settings
  ipcMain.handle('settings:get', async () => {
    return getSettings();
  });

  ipcMain.handle('settings:set', async (event, settings) => {
    return saveSettings(settings);
  });

  // Real-time protection toggle
  ipcMain.handle('protection:toggle', async (event, enabled) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    if (enabled) {
      await coreEngine.startWatcher();
    } else {
      await coreEngine.stopWatcher();
    }
    updateTrayMenu(enabled ? 'protected' : 'disabled');
    return { enabled };
  });

  // File picker
  ipcMain.handle('dialog:open-file', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      properties: ['openFile'],
      title: 'Select File to Scan',
    });
    return result;
  });

  ipcMain.handle('dialog:open-directory', async () => {
    const result = await dialog.showOpenDialog(mainWindow, {
      properties: ['openDirectory'],
      title: 'Select Folder to Scan',
    });
    return result;
  });

  // API key management (uses keytar for secure storage)
  ipcMain.handle('keychain:set', async (event, { service, account, password }) => {
    try {
      const keytar = require('keytar');
      await keytar.setPassword(service, account, password);
      return { success: true };
    } catch (err) {
      return { error: err.message };
    }
  });

  ipcMain.handle('keychain:get', async (event, { service, account }) => {
    try {
      const keytar = require('keytar');
      const password = await keytar.getPassword(service, account);
      return { password };
    } catch (err) {
      return { error: err.message };
    }
  });

  // Whitelist management
  ipcMain.handle('whitelist:add', async (event, filePath) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    return coreEngine.db.addToWhitelist(filePath);
  });

  ipcMain.handle('whitelist:remove', async (event, filePath) => {
    if (!coreEngine) return { error: 'Engine not initialized' };
    return coreEngine.db.removeFromWhitelist(filePath);
  });

  ipcMain.handle('whitelist:list', async () => {
    if (!coreEngine) return [];
    return coreEngine.db.getWhitelist();
  });
}

// ── Settings persistence ──────────────────────────────────────────────────────
const settingsPath = path.join(app.getPath('userData'), 'settings.json');
const defaultSettings = {
  realTimeProtection: true,
  watchedPaths: [],
  scanOnStartup: false,
  scheduledScan: { enabled: false, frequency: 'daily', time: '03:00' },
  notifications: { sound: true, tray: true, popup: true },
  aiAnalysis: true,
  virusTotalEnabled: true,
  signatureUpdateFrequency: 'daily',
  theme: 'dark',
  exclusions: [],
};

function getSettings() {
  try {
    if (fs.existsSync(settingsPath)) {
      return { ...defaultSettings, ...JSON.parse(fs.readFileSync(settingsPath, 'utf8')) };
    }
  } catch (_) {}
  return defaultSettings;
}

function saveSettings(updates) {
  const current = getSettings();
  const merged = { ...current, ...updates };
  fs.writeFileSync(settingsPath, JSON.stringify(merged, null, 2));
  return merged;
}

// ── Engine event bridge ───────────────────────────────────────────────────────
function bridgeEngineEvents() {
  if (!coreEngine) return;

  coreEngine.on('scan:progress', (data) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('scan:progress', data);
    }
  });

  coreEngine.on('scan:complete', (data) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('scan:complete', data);
      updateTrayMenu('protected');
    }
  });

  coreEngine.on('threat:detected', (threat) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('threat:detected', threat);
      updateTrayMenu('threat');
    }

    // OS notification
    const settings = getSettings();
    if (settings.notifications.tray) {
      new Notification({
        title: 'Sentinel AV — Threat Detected',
        body: `${threat.threatName || 'Suspicious file'} found in ${path.basename(threat.filePath)}`,
        urgency: 'critical',
      }).show();
    }
  });

  coreEngine.on('ransomware:alert', (data) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('ransomware:alert', data);
      mainWindow.show();
      mainWindow.focus();
    }
    updateTrayMenu('threat');
  });

  coreEngine.on('scan:status', (status) => {
    updateTrayMenu(status);
  });

  coreEngine.on('activity', (entry) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('activity:new', entry);
    }
  });
}

// ── App lifecycle ─────────────────────────────────────────────────────────────
app.whenReady().then(async () => {
  createWindow();
  createTray();
  registerIpcHandlers();

  // Initialize engine
  try {
    const { CoreEngine } = require('../engine/core');
    const settings = getSettings();
    coreEngine = new CoreEngine(settings, app.getPath('userData'));
    await coreEngine.init();
    bridgeEngineEvents();

    if (settings.realTimeProtection) {
      await coreEngine.startWatcher();
    }
  } catch (err) {
    console.error('[Main] Engine init failed:', err);
  }

  // Auto-launch setup
  try {
    const AutoLaunch = require('electron-auto-launch');
    const autoLaunch = new AutoLaunch({ name: 'Sentinel AV', isHidden: true });
    const settings = getSettings();
    if (settings.autoLaunch) {
      autoLaunch.enable();
    }
  } catch (_) {}
});

app.on('window-all-closed', () => {
  // Keep running in tray on all platforms
});

app.on('before-quit', () => {
  isQuitting = true;
  if (coreEngine) {
    coreEngine.shutdown();
  }
});

app.on('activate', () => {
  if (mainWindow) {
    mainWindow.show();
  }
});
