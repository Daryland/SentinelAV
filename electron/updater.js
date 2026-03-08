'use strict';

const { autoUpdater } = require('electron-updater');
const { ipcMain } = require('electron');

autoUpdater.autoDownload = false;
autoUpdater.autoInstallOnAppQuit = true;

autoUpdater.on('update-available', (info) => {
  if (global.mainWindow) {
    global.mainWindow.webContents.send('update:available', {
      version: info.version,
      releaseDate: info.releaseDate,
    });
  }
});

autoUpdater.on('update-downloaded', () => {
  if (global.mainWindow) {
    global.mainWindow.webContents.send('update:downloaded');
  }
});

ipcMain.handle('updater:check', async () => {
  try {
    return await autoUpdater.checkForUpdates();
  } catch (err) {
    return { error: err.message };
  }
});

ipcMain.handle('updater:install', () => {
  autoUpdater.quitAndInstall();
});

module.exports = { autoUpdater };
