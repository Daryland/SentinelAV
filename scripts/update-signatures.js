#!/usr/bin/env node
'use strict';

/**
 * Sentinel AV — Signature Update Script
 *
 * Pulls threat intelligence from free public feeds:
 *  - MalwareBazaar (abuse.ch) — malware hash feeds
 *  - Bootstraps local YARA rules from bundled definitions
 *
 * Run: node scripts/update-signatures.js
 * Or schedule via cron/task scheduler based on user settings.
 */

const path = require('path');
const fs = require('fs');
const https = require('https');
const { ThreatDatabase } = require('../engine/database');

const FEEDS = [
  {
    name: 'MalwareBazaar Recent (100)',
    url: 'https://mb-api.abuse.ch/api/v1/',
    method: 'POST',
    body: JSON.stringify({ query: 'get_recent', selector: '100' }),
    parser: parseMalwareBazaar,
  },
];

async function fetchFeed(feed) {
  return new Promise((resolve, reject) => {
    const url = new URL(feed.url);
    const options = {
      hostname: url.hostname,
      path: url.pathname,
      method: feed.method || 'GET',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'SentinelAV/1.0' },
      timeout: 15000,
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(new Error(`Failed to parse ${feed.name}: ${err.message}`));
        }
      });
    });

    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error(`Timeout: ${feed.name}`)); });

    if (feed.body) req.write(feed.body);
    req.end();
  });
}

function parseMalwareBazaar(data) {
  if (data.query_status !== 'ok' || !Array.isArray(data.data)) return [];
  return data.data.map(item => ({
    hash: item.sha256_hash,
    threatName: item.signature || item.tags?.[0] || 'MalwareBazaar Sample',
    threatType: item.file_type || 'Unknown',
    severity: 'High',
    source: 'malwarebazaar',
  })).filter(r => r.hash && r.hash.length === 64);
}

async function updateSignatures(userDataPath) {
  console.log('[UpdateService] Starting signature update...');
  const db = new ThreatDatabase(userDataPath || path.join(require('os').homedir(), '.sentinel-av'));
  db.init();

  let total = 0;
  let errors = 0;

  for (const feed of FEEDS) {
    try {
      console.log(`[UpdateService] Fetching ${feed.name}...`);
      const raw = await fetchFeed(feed);
      const records = feed.parser(raw);

      for (const rec of records) {
        try {
          db.addSignature(rec.hash, rec.threatName, rec.threatType, rec.severity, rec.source);
          total++;
        } catch (_) {}
      }

      console.log(`[UpdateService] ${feed.name}: +${records.length} signatures`);
    } catch (err) {
      console.error(`[UpdateService] Feed error (${feed.name}):`, err.message);
      errors++;
    }
  }

  // Update YARA rules from bundled definitions
  const yaraDir = path.join(__dirname, '..', 'signatures', 'yara');
  if (fs.existsSync(yaraDir)) {
    const files = fs.readdirSync(yaraDir).filter(f => f.endsWith('.yar') || f.endsWith('.yara'));
    for (const file of files) {
      try {
        const content = fs.readFileSync(path.join(yaraDir, file), 'utf8');
        const name = path.basename(file, path.extname(file));
        db.sigDb.prepare(
          'INSERT OR REPLACE INTO yara_rules (name, rule_text, category) VALUES (?, ?, ?)'
        ).run(name, content, 'bundled');
        console.log(`[UpdateService] YARA rule loaded: ${name}`);
      } catch (_) {}
    }
  }

  db.close();
  console.log(`[UpdateService] Update complete. Added ${total} signatures. Errors: ${errors}`);
  return { total, errors };
}

// Run if called directly
if (require.main === module) {
  const userDataPath = process.argv[2] || path.join(require('os').homedir(), '.sentinel-av-data');
  fs.mkdirSync(userDataPath, { recursive: true });
  updateSignatures(userDataPath).catch(err => {
    console.error('[UpdateService] Fatal:', err.message);
    process.exit(1);
  });
}

module.exports = { updateSignatures };
