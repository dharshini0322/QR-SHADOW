import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import 'dotenv/config';
import { GoogleGenAI } from '@google/genai';
import { analyzeQrContent, classifyRiskLevel } from './src/shared/threatEngine.ts';
import type { ScanRecord, ScanSource, ThreatFinding, VerificationStatus } from './src/shared/types.ts';
import {
  clearAllScans,
  deleteScanById,
  generateScanId,
  getDashboardStats,
  getScanById,
  getSettings,
  getTotalScanCount,
  insertScan,
  listScans,
  saveSettings,
  updateScanAiSummary,
} from './server/db.ts';
import { runExternalThreatIntel } from './server/threatIntel.ts';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Security response headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self)');
  next();
});

const geminiApiKey = process.env.GEMINI_API_KEY?.trim();
const aiClient = geminiApiKey
  ? new GoogleGenAI({
      apiKey: geminiApiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    })
  : null;

function isValidScanSource(value: unknown): value is ScanSource {
  return value === 'upload' || value === 'camera' || value === 'manual' || value === 'sample';
}

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const str = String(value ?? '');
  // Mitigate CSV formula injection
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

// Health / Integration status (never exposes secret values)
app.get('/api/status', (_req, res) => {
  res.json({
    gemini: {
      configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      envVar: 'GEMINI_API_KEY',
    },
    googleSafeBrowsing: {
      configured: Boolean(process.env.SAFE_BROWSING_API_KEY?.trim()),
      envVar: 'SAFE_BROWSING_API_KEY',
    },
    virusTotal: {
      configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
      envVar: 'VIRUSTOTAL_API_KEY',
    },
    urlhaus: {
      configured: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
      envVar: 'URLHAUS_AUTH_KEY',
      publicLookupSupported: true,
    },
    database: {
      engine: 'SQLite (node:sqlite DatabaseSync)',
      persistent: true,
      totalRecords: getTotalScanCount(),
    },
  });
});

// Dashboard stats
app.get('/api/dashboard', (_req, res) => {
  try {
    res.json(getDashboardStats());
  } catch {
    res.status(500).json({ error: 'Unable to compute dashboard statistics.' });
  }
});

// Analyze a QR payload and persist to SQLite
app.post('/api/analyze', async (req, res) => {
  try {
    const body = req.body as { content?: unknown; source?: unknown; isSimulated?: unknown };
    if (typeof body.content !== 'string' || !body.content.trim()) {
      res.status(400).json({ error: 'Decoded QR payload text is required.' });
      return;
    }

    const rawContent = body.content.trim().slice(0, 4096);
    const source: ScanSource = isValidScanSource(body.source) ? body.source : 'manual';
    const isSimulated = Boolean(body.isSimulated) || source === 'sample';

    const local = analyzeQrContent(rawContent);
    const settings = getSettings();

    // Never fetch the untrusted QR URL itself; only query allowlisted threat-intel APIs
    const intelResults = await runExternalThreatIntel(
      local.structure.normalizedUrl,
      settings.enableExternalIntel,
      isSimulated,
    );

    const combinedFindings: ThreatFinding[] = [...local.findings];
    let finalScore = local.riskScore;
    let verifiedMalicious = false;
    let externalChecked = false;

    for (const intel of intelResults) {
      if (intel.status === 'clean_no_match' || intel.status === 'malicious_match' || intel.status === 'suspicious_match') {
        externalChecked = true;
      }
      if (intel.status === 'malicious_match') {
        verifiedMalicious = true;
        finalScore = Math.max(finalScore, 88);
        combinedFindings.push({
          id: `INTEL-${intel.provider}-MAL`,
          code: `INTEL_${intel.provider.toUpperCase()}_MATCH`,
          severity: 'critical',
          scoreImpact: 60,
          category: 'external_intel',
          verified: true,
          evidence: intel.details || intel.label,
          titleEn: `${intel.label} verified malicious threat`,
          titleTa: `${intel.label} தீங்கிழைக்கும் அச்சுறுத்தலை உறுதிப்படுத்தியது`,
          explanationEn: intel.summaryEn,
          explanationTa: intel.summaryTa,
          recommendationEn: 'Do not visit this URL under any circumstances. Block or report it.',
          recommendationTa: 'எந்த சூழ்நிலையிலும் இந்த இணைய முகவரியைத் திறக்க வேண்டாம்.',
        });
      } else if (intel.status === 'suspicious_match') {
        finalScore = Math.max(finalScore, 52);
        combinedFindings.push({
          id: `INTEL-${intel.provider}-SUSP`,
          code: `INTEL_${intel.provider.toUpperCase()}_SUSP`,
          severity: 'high',
          scoreImpact: 25,
          category: 'external_intel',
          verified: false,
          evidence: intel.details || intel.label,
          titleEn: `${intel.label} flagged suspicious activity`,
          titleTa: `${intel.label} சந்தேகத்திற்குரிய செயல்பாட்டைக் குறிப்பிட்டது`,
          explanationEn: intel.summaryEn,
          explanationTa: intel.summaryTa,
          recommendationEn: 'Avoid entering credentials or interacting with this site.',
          recommendationTa: 'இந்த இணையதளத்தில் கடவுச்சொல் அல்லது தனிப்பட்ட தகவல்களை உள்ளிட வேண்டாம்.',
        });
      }
    }

    finalScore = Math.max(0, Math.min(100, Math.round(finalScore)));
    const riskLevel = classifyRiskLevel(finalScore);

    let verificationStatus: VerificationStatus = 'local_only';
    if (verifiedMalicious) {
      verificationStatus = 'verified_malicious';
    } else if (externalChecked) {
      verificationStatus = finalScore >= 30 ? 'unverified_suspicious' : 'external_checked';
    } else if (finalScore >= 30) {
      verificationStatus = 'unverified_suspicious';
    }

    const record: ScanRecord = {
      id: generateScanId(),
      rawContent,
      contentType: local.structure.contentType,
      normalizedUrl: local.structure.normalizedUrl,
      protocol: local.structure.protocol,
      domain: local.structure.domain,
      port: local.structure.port,
      path: local.structure.path,
      query: local.structure.query,
      subdomainDepth: local.structure.subdomainDepth,
      urlLength: local.structure.urlLength,
      riskScore: finalScore,
      riskLevel,
      source,
      isSimulated,
      verificationStatus,
      findings: combinedFindings,
      intelResults,
      aiSummaryEn: null,
      aiSummaryTa: null,
      createdAt: new Date().toISOString(),
    };

    insertScan(record);
    res.status(201).json(record);
  } catch {
    res.status(500).json({ error: 'Analysis failed while processing the QR payload.' });
  }
});

// Optional Gemini AI Forensic Summary (server-side only via @google/genai Interactions API)
app.post('/api/ai-explain', async (req, res) => {
  try {
    const body = req.body as { scanId?: unknown };
    if (typeof body.scanId !== 'string' || !body.scanId.trim()) {
      res.status(400).json({ error: 'Valid scanId is required.' });
      return;
    }

    const scan = getScanById(body.scanId.trim());
    if (!scan) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }

    if (!aiClient) {
      res.status(503).json({
        error: 'Gemini AI API key is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets to enable AI forensic summaries.',
      });
      return;
    }

    const prompt = [
      'You are a cybersecurity threat analyst writing a concise, plain-language QR code forensic explanation.',
      'Never tell the user a URL is guaranteed safe. Clearly note that heuristic results alone cannot prove safety.',
      'Return JSON with exactly two keys: "summaryEn" (2-3 clear English sentences) and "summaryTa" (2-3 clear natural Tamil sentences).',
      `Scan Payload: ${scan.rawContent.slice(0, 500)}`,
      `Content Type: ${scan.contentType}`,
      `Risk Score: ${scan.riskScore}/100 (${scan.riskLevel})`,
      `Verification Status: ${scan.verificationStatus}`,
      `Detected Findings: ${scan.findings.map((f) => `${f.titleEn} (${f.severity})`).join('; ') || 'None'}`,
    ].join('\n');

    const interaction = await aiClient.interactions.create({
      model: 'gemini-helium',
      input: prompt,
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            summaryEn: { type: 'string' },
            summaryTa: { type: 'string' },
          },
          required: ['summaryEn', 'summaryTa'],
        },
      },
    });

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      res.status(502).json({ error: 'AI service returned an empty response.' });
      return;
    }

    const parsed = JSON.parse(rawText) as { summaryEn?: string; summaryTa?: string };
    const summaryEn = (parsed.summaryEn || '').trim();
    const summaryTa = (parsed.summaryTa || '').trim();
    if (!summaryEn || !summaryTa) {
      res.status(502).json({ error: 'AI service returned an incomplete summary.' });
      return;
    }

    const updated = updateScanAiSummary(scan.id, summaryEn, summaryTa);
    res.json(updated);
  } catch (err) {
    const message = err instanceof Error ? err.message : '';
    if (message.includes('403') || message.includes('PERMISSION_DENIED') || message.includes('API_KEY_INVALID')) {
      res.status(502).json({
        error: 'Gemini API key was rejected. Please verify GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }
    if (message.includes('429') || message.includes('RESOURCE_EXHAUSTED')) {
      res.status(429).json({
        error: 'AI quota limit reached. Try again later or check your key in Settings > Secrets.',
      });
      return;
    }
    res.status(502).json({ error: 'Unable to generate AI forensic summary right now.' });
  }
});

// Scan history routes
app.get('/api/scans', (req, res) => {
  try {
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const riskLevel = typeof req.query.riskLevel === 'string' ? req.query.riskLevel : undefined;
    const source = typeof req.query.source === 'string' ? req.query.source : undefined;
    res.json(listScans({ search, riskLevel, source }));
  } catch {
    res.status(500).json({ error: 'Failed to retrieve scan history.' });
  }
});

app.get('/api/scans/export/csv', (_req, res) => {
  try {
    const scans = listScans();
    const headers = [
      'Scan ID',
      'Date (ISO)',
      'Source',
      'Simulated',
      'Content Type',
      'Domain',
      'Protocol',
      'Risk Score',
      'Risk Level',
      'Verification Status',
      'Findings Count',
      'Key Findings',
      'Extracted Content',
    ];

    const lines = [headers.map(escapeCsvCell).join(',')];
    for (const s of scans) {
      lines.push(
        [
          s.id,
          s.createdAt,
          s.source,
          s.isSimulated ? 'Yes' : 'No',
          s.contentType,
          s.domain ?? '',
          s.protocol ?? '',
          s.riskScore,
          s.riskLevel,
          s.verificationStatus,
          s.findings.filter((f) => f.severity !== 'info').length,
          s.findings
            .filter((f) => f.severity !== 'info')
            .map((f) => f.titleEn)
            .join(' | '),
          s.rawContent,
        ]
          .map(escapeCsvCell)
          .join(','),
      );
    }

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="qr-shadow-scan-history.csv"');
    res.send(lines.join('\r\n'));
  } catch {
    res.status(500).json({ error: 'Failed to export scan history CSV.' });
  }
});

app.get('/api/scans/:id', (req, res) => {
  try {
    const scan = getScanById(req.params.id);
    if (!scan) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.json(scan);
  } catch {
    res.status(500).json({ error: 'Failed to retrieve scan record.' });
  }
});

app.delete('/api/scans/:id', (req, res) => {
  try {
    const deleted = deleteScanById(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.json({ deleted: true, id: req.params.id });
  } catch {
    res.status(500).json({ error: 'Failed to delete scan record.' });
  }
});

app.delete('/api/scans', (_req, res) => {
  try {
    const deletedCount = clearAllScans();
    res.json({ cleared: true, deletedCount });
  } catch {
    res.status(500).json({ error: 'Failed to clear scan history.' });
  }
});

// Settings routes
app.get('/api/settings', (_req, res) => {
  try {
    res.json(getSettings());
  } catch {
    res.status(500).json({ error: 'Failed to read settings.' });
  }
});

app.put('/api/settings', (req, res) => {
  try {
    const body = req.body as Record<string, unknown>;
    const updated = saveSettings({
      language: body.language === 'ta' ? 'ta' : body.language === 'en' ? 'en' : undefined,
      enableExternalIntel: typeof body.enableExternalIntel === 'boolean' ? body.enableExternalIntel : undefined,
      enableAnimations: typeof body.enableAnimations === 'boolean' ? body.enableAnimations : undefined,
      autoRunAiExplanation: typeof body.autoRunAiExplanation === 'boolean' ? body.autoRunAiExplanation : undefined,
    });
    res.json(updated);
  } catch {
    res.status(500).json({ error: 'Failed to save settings.' });
  }
});

// Start Vite dev middleware in dev, or serve static dist in production
async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.use((req, res, next) => {
        if (req.path.startsWith('/api/')) {
          next();
          return;
        }
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`QR SHADOW server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start QR SHADOW server:', err);
  process.exit(1);
});
