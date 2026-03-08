'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// Validate channel names to prevent injection attacks
const ALLOWED_INVOKE_CHANNELS = new Set([
  'engine:status',
  'scan:start',
  'scan:cancel',
  'db:scan-history',
  'db:threats',
  'quarantine:list',
  'quarantine:restore',
  'quarantine:delete',
  'settings:get',
  'settings:set',
  'protection:toggle',
  'dialog:open-file',
  'dialog:open-directory',
  'keychain:set',
  'keychain:get',
  'whitelist:add',
  'whitelist:remove',
  'whitelist:list',
]);

const ALLOWED_RECEIVE_CHANNELS = new Set([
  'scan:progress',
  'scan:complete',
  'threat:detected',
  'ransomware:alert',
  'activity:new',
  'update:available',
  'update:downloaded',
]);

// Sanitize data before passing to renderer — treat renderer as untrusted
function sanitize(data) {
  if (typeof data === 'string') {
    return data.slice(0, 10000); // prevent huge strings
  }
  if (typeof data === 'object' && data !== null) {
    return JSON.parse(JSON.stringify(data)); // deep clone, strip prototype
  }
  return data;
}

contextBridge.exposeInMainWorld('sentinelAPI', {
  // Invoke main process handlers
  invoke: (channel, ...args) => {
    if (!ALLOWED_INVOKE_CHANNELS.has(channel)) {
      throw new Error(`IPC channel not allowed: ${channel}`);
    }
    return ipcRenderer.invoke(channel, ...args.map(sanitize));
  },

  // Subscribe to main process events
  on: (channel, callback) => {
    if (!ALLOWED_RECEIVE_CHANNELS.has(channel)) {
      throw new Error(`IPC receive channel not allowed: ${channel}`);
    }
    const handler = (event, data) => callback(sanitize(data));
    ipcRenderer.on(channel, handler);
    // Return unsubscribe function
    return () => ipcRenderer.removeListener(channel, handler);
  },

  // One-time listener
  once: (channel, callback) => {
    if (!ALLOWED_RECEIVE_CHANNELS.has(channel)) {
      throw new Error(`IPC receive channel not allowed: ${channel}`);
    }
    ipcRenderer.once(channel, (event, data) => callback(sanitize(data)));
  },

  // Platform info (safe, read-only)
  platform: process.platform,
});
