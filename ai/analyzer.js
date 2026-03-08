'use strict';

const Anthropic = require('@anthropic-ai/sdk');

const MODEL = 'claude-opus-4-6';
const MAX_TOKENS = 1024;

// Build a context-rich prompt for Claude to analyze a suspicious file
function buildPrompt(fileMetadata, heuristicReport) {
  const flags = heuristicReport.flags || [];
  const strings = (heuristicReport.suspiciousStrings || []).slice(0, 10);

  return `You are a senior cybersecurity analyst at a top security firm. A file has been flagged as suspicious by an automated antivirus scanner. Analyze the following report and provide a detailed threat assessment.

IMPORTANT: Respond ONLY with valid JSON matching the schema below. No markdown, no explanation outside the JSON.

FILE METADATA:
${JSON.stringify({
  fileName: fileMetadata.filePath ? fileMetadata.filePath.split(/[\\/]/).pop() : 'unknown',
  fileExtension: fileMetadata.filePath ? '.' + fileMetadata.filePath.split('.').pop().toLowerCase() : 'unknown',
  fileSizeBytes: fileMetadata.fileSize || 0,
  sha256: fileMetadata.fileHash || 'unknown',
}, null, 2)}

HEURISTIC ANALYSIS RESULTS:
${JSON.stringify({
  suspicionScore: heuristicReport.suspicionScore,
  isPEExecutable: heuristicReport.isPE,
  entropy: heuristicReport.entropy,
  hasMacros: heuristicReport.hasMacros,
  flagsTriggered: flags,
  suspiciousStringsFound: strings,
  recommendation: heuristicReport.recommendation,
}, null, 2)}

Respond with this exact JSON structure:
{
  "threatType": "string — one of: Ransomware, Trojan, Spyware, Keylogger, Worm, Cryptominer, Rootkit, Adware, Phishing Payload, PUA, Dropper, Backdoor, Unknown, Benign",
  "explanation": "string — 2-4 sentences in plain English explaining what this file likely does and why it was flagged, suitable for a non-technical user",
  "severity": "string — one of: Critical, High, Medium, Low",
  "recommendation": "string — one of: Quarantine, Delete, Monitor, Whitelist",
  "confidence": "number — 0-100, how confident you are in this assessment",
  "iocs": ["array of strings — specific indicators of compromise found, e.g. suspicious strings, behavioral patterns"]
}`;
}

async function analyzeWithClaude(fileMetadata, heuristicReport, apiKey) {
  if (!apiKey) {
    throw new Error('Anthropic API key not configured');
  }

  const client = new Anthropic({ apiKey });

  const response = await client.messages.create({
    model: MODEL,
    max_tokens: MAX_TOKENS,
    messages: [
      {
        role: 'user',
        content: buildPrompt(fileMetadata, heuristicReport),
      },
    ],
  });

  const text = response.content[0]?.text || '';

  // Extract JSON from response (handle any leading/trailing whitespace)
  const jsonMatch = text.match(/\{[\s\S]*\}/);
  if (!jsonMatch) {
    throw new Error('AI response did not contain valid JSON');
  }

  const parsed = JSON.parse(jsonMatch[0]);

  // Validate required fields
  const required = ['threatType', 'explanation', 'severity', 'recommendation', 'confidence', 'iocs'];
  for (const field of required) {
    if (!(field in parsed)) {
      throw new Error(`AI response missing field: ${field}`);
    }
  }

  return parsed;
}

// Batch analysis for scan summary report
async function generateScanSummary(scanResults, apiKey) {
  if (!apiKey || scanResults.length === 0) return null;

  const client = new Anthropic({ apiKey });

  const threatSummary = scanResults.map(r => ({
    file: r.filePath?.split(/[\\/]/).pop(),
    threat: r.threatName,
    severity: r.severity,
    score: r.suspicionScore,
  }));

  const response = await client.messages.create({
    model: MODEL,
    max_tokens: 512,
    messages: [{
      role: 'user',
      content: `You are a cybersecurity analyst. Summarize these threats found during a scan in 2-3 sentences for a non-technical user. Focus on the most critical findings and recommended immediate actions.

Threats found:
${JSON.stringify(threatSummary, null, 2)}

Respond with only a plain English paragraph — no JSON, no headers.`,
    }],
  });

  return response.content[0]?.text || '';
}

module.exports = { analyzeWithClaude, generateScanSummary };
