import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  deleteImageHistory,
  deleteScanById,
  formatScanMeta,
  getPreviousScanRow,
  getQualityGateSettings,
  getReportsStoreDir,
  getScanRowById,
  listHistoryGroupedByDate,
  listImagesSummary,
  updateQualityGateSettings,
} from './db.js';
import { inspectLocalImage, listLocalImages, pingDocker } from './dockerClient.js';
import {
  diffParsedReports,
  parseTrivyReport,
  vulnerabilitiesToCsv,
} from './reportParser.js';
import { startReportWatcher, syncSharedReports } from './reportWatcher.js';
import {
  enqueueDbUpdate,
  enqueueImageScan,
  enqueueWorkspaceScan,
  getJob,
  getTrivyDbStatus,
  getTrivyVersion,
  listJobs,
  saveParsedScan,
} from './trivyRunner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8080);
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.resolve(__dirname, '../../public');

const app = express();
app.use(express.json({ limit: '100mb' }));

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

// System status: Docker socket, Trivy version, DB cache, active jobs
app.get('/api/system/status', async (req, res) => {
  const [docker, trivy, localImages] = await Promise.all([
    pingDocker(),
    getTrivyVersion(),
    listLocalImages('').catch(() => []),
  ]);

  const dbStatus = getTrivyDbStatus();
  const jobs = listJobs();
  const activeJobs = jobs.filter(
    (j) => j.status === 'running' || j.status === 'queued'
  );

  res.json({
    docker: {
      ...docker,
      localImagesCount: localImages.length,
    },
    trivy: {
      ...trivy,
      db: dbStatus,
    },
    activeJobsCount: activeJobs.length,
    qualityGate: getQualityGateSettings(),
  });
});

// Autocomplete local Docker images from /var/run/docker.sock
app.get('/api/docker/images', async (req, res) => {
  try {
    const q = String(req.query.q || '');
    const images = await listLocalImages(q);
    res.json({ images, total: images.length });
  } catch (err) {
    res.status(503).json({
      error: `Unable to query Docker socket: ${err.message}`,
      images: [],
    });
  }
});

// Trigger a new Trivy scan (image or mounted workspace)
app.post('/api/scans', (req, res) => {
  try {
    const {
      targetType = 'image',
      imageName = '',
      ignoreUnfixed = false,
      skipDbUpdate = false,
      includeSecrets = true,
    } = req.body || {};

    let job;
    if (targetType === 'workspace') {
      job = enqueueWorkspaceScan({ ignoreUnfixed, skipDbUpdate });
    } else {
      job = enqueueImageScan({
        imageName,
        ignoreUnfixed,
        skipDbUpdate,
        includeSecrets,
      });
    }

    res.status(202).json({ job });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Trigger vulnerability DB update in shared trivy-cache volume
app.post('/api/system/update-db', (req, res) => {
  const job = enqueueDbUpdate();
  res.status(202).json({ job });
});

// Sync CLI reports created by trivy-scan service in /reports
app.post('/api/reports/sync', async (req, res) => {
  try {
    const result = await syncSharedReports();
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Upload/import an existing Trivy JSON report directly from UI
app.post('/api/scans/import', async (req, res) => {
  try {
    const { report, imageName } = req.body || {};
    if (!report || typeof report !== 'object') {
      return res.status(400).json({ error: 'Missing Trivy JSON report object' });
    }
    if (!report.Results && !report.ArtifactName && !report.SchemaVersion) {
      return res
        .status(400)
        .json({ error: 'JSON does not appear to be a valid Trivy report' });
    }

    const id = crypto.randomUUID();
    const reportPath = path.join(getReportsStoreDir(), `${id}.json`);
    fs.writeFileSync(reportPath, JSON.stringify(report));

    const resolvedName = imageName || report.ArtifactName || 'imported-report';
    const dockerInspect =
      report.ArtifactType === 'container_image'
        ? await inspectLocalImage(resolvedName)
        : null;

    const parsed = parseTrivyReport(report, {
      imageName: resolvedName,
      dockerInspect,
    });

    const scan = saveParsedScan({
      id,
      parsed,
      reportPath,
      scannedAt: report.CreatedAt || new Date().toISOString(),
      source: 'upload',
    });

    res.status(201).json({ scan });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// List active & recent background scan jobs
app.get('/api/jobs', (req, res) => {
  res.json({ jobs: listJobs() });
});

app.get('/api/jobs/:id', (req, res) => {
  const job = getJob(req.params.id);
  if (!job) return res.status(404).json({ error: 'Job not found' });
  res.json({ job });
});

// Scanned images grouped summary (with per-image date history & sparkline trend)
app.get('/api/images', (req, res) => {
  const images = listImagesSummary();
  res.json({ images });
});

// Scan history grouped by date (optionally filtered to one image)
app.get('/api/history', (req, res) => {
  const image = String(req.query.image || '').trim();
  const days = listHistoryGroupedByDate(image);
  res.json({ days, image: image || null });
});

// Full detailed scan report
app.get('/api/scans/:id', (req, res) => {
  const row = getScanRowById(req.params.id);
  if (!row) return res.status(404).json({ error: 'Scan report not found' });

  if (!fs.existsSync(row.report_path)) {
    return res
      .status(404)
      .json({ error: 'Stored JSON report file is missing on disk' });
  }

  try {
    const raw = JSON.parse(fs.readFileSync(row.report_path, 'utf8'));
    const parsed = parseTrivyReport(raw, {
      imageName: row.image_name,
    });
    const meta = formatScanMeta(row);
    const prevRow = getPreviousScanRow(row.image_name, row.scanned_at, row.id);
    const imageHistory = listHistoryGroupedByDate(row.image_name);

    res.json({
      scan: meta,
      previousScan: prevRow ? formatScanMeta(prevRow) : null,
      report: parsed,
      historyByDate: imageHistory,
    });
  } catch (err) {
    res.status(500).json({ error: `Failed to parse report: ${err.message}` });
  }
});

// Download raw Trivy JSON
app.get('/api/scans/:id/raw', (req, res) => {
  const row = getScanRowById(req.params.id);
  if (!row || !fs.existsSync(row.report_path)) {
    return res.status(404).json({ error: 'Report not found' });
  }
  const safeName = row.image_name.replace(/[^a-zA-Z0-9._-]/g, '_');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="trivy-${safeName}-${row.scan_date}.json"`
  );
  res.type('application/json');
  fs.createReadStream(row.report_path).pipe(res);
});

// Export vulnerabilities as CSV
app.get('/api/scans/:id/csv', (req, res) => {
  const row = getScanRowById(req.params.id);
  if (!row || !fs.existsSync(row.report_path)) {
    return res.status(404).json({ error: 'Report not found' });
  }
  const raw = JSON.parse(fs.readFileSync(row.report_path, 'utf8'));
  const parsed = parseTrivyReport(raw, { imageName: row.image_name });
  const csv = vulnerabilitiesToCsv(parsed);
  const safeName = row.image_name.replace(/[^a-zA-Z0-9._-]/g, '_');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="trivy-${safeName}-${row.scan_date}.csv"`
  );
  res.type('text/csv; charset=utf-8');
  res.send(csv);
});

// Compare two scans (CVE delta)
app.get('/api/scans/:id/compare/:otherId', (req, res) => {
  const curRow = getScanRowById(req.params.id);
  const prevRow = getScanRowById(req.params.otherId);
  if (!curRow || !prevRow) {
    return res.status(404).json({ error: 'One or both scans not found' });
  }
  if (!fs.existsSync(curRow.report_path) || !fs.existsSync(prevRow.report_path)) {
    return res.status(404).json({ error: 'Report file missing on disk' });
  }

  const curParsed = parseTrivyReport(
    JSON.parse(fs.readFileSync(curRow.report_path, 'utf8')),
    { imageName: curRow.image_name }
  );
  const prevParsed = parseTrivyReport(
    JSON.parse(fs.readFileSync(prevRow.report_path, 'utf8')),
    { imageName: prevRow.image_name }
  );

  res.json({
    current: formatScanMeta(curRow),
    previous: formatScanMeta(prevRow),
    diff: diffParsedReports(curParsed, prevParsed),
  });
});

// Delete single scan
app.delete('/api/scans/:id', (req, res) => {
  const deleted = deleteScanById(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Scan not found' });
  res.json({ deleted: true });
});

// Delete all scans for an image
app.delete('/api/images/:encodedName', (req, res) => {
  const name = decodeURIComponent(req.params.encodedName);
  const count = deleteImageHistory(name);
  res.json({ deleted: count, imageName: name });
});

// Quality Gate settings
app.get('/api/settings/quality-gate', (req, res) => {
  res.json({ policy: getQualityGateSettings() });
});

app.put('/api/settings/quality-gate', (req, res) => {
  const updated = updateQualityGateSettings(req.body || {});
  res.json({ policy: updated });
});

// Serve built frontend SPA
if (fs.existsSync(PUBLIC_DIR)) {
  app.use(express.static(PUBLIC_DIR, { maxAge: '1h', index: false }));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });
}

app.use((err, req, res, next) => {
  console.error('[trivy-ui] unhandled error:', err);
  res.status(500).json({ error: err.message || 'Internal server error' });
});

startReportWatcher(8000);

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[trivy-ui] listening on http://0.0.0.0:${PORT}`);
});
