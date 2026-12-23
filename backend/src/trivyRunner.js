import { spawn, execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  getReportsStoreDir,
  insertScan,
  formatScanMeta,
} from './db.js';
import { inspectLocalImage } from './dockerClient.js';
import { parseTrivyReport } from './reportParser.js';

const TRIVY_BIN = process.env.TRIVY_BIN || 'trivy';
const TRIVY_CACHE_DIR = process.env.TRIVY_CACHE_DIR || '/root/.cache';
const WORKSPACE_DIR = process.env.WORKSPACE_DIR || '/workspace';

const IMAGE_REF_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,255}$/;

// Active and recent scan jobs (kept in memory for live progress polling)
const jobs = new Map();
const jobQueue = [];
let activeRunning = false;

let cachedTrivyVersion = null;

export function getTrivyVersion() {
  return new Promise((resolve) => {
    if (cachedTrivyVersion) return resolve(cachedTrivyVersion);
    execFile(TRIVY_BIN, ['--version'], { timeout: 5000 }, (err, stdout) => {
      if (err) {
        return resolve({ version: 'unavailable', error: err.message });
      }
      const match = stdout.match(/Version:\s*([^\s]+)/i);
      const version = match ? match[1] : stdout.trim().split('\n')[0];
      cachedTrivyVersion = { version };
      resolve(cachedTrivyVersion);
    });
  });
}

export function getTrivyDbStatus() {
  const metaPath = path.join(TRIVY_CACHE_DIR, 'db', 'metadata.json');
  try {
    if (!fs.existsSync(metaPath)) {
      return { cached: false, updatedAt: null, nextUpdate: null };
    }
    const data = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    return {
      cached: true,
      version: data.Version || null,
      updatedAt: data.UpdatedAt || null,
      nextUpdate: data.NextUpdate || null,
      downloadedAt: data.DownloadedAt || null,
    };
  } catch {
    return { cached: false, updatedAt: null, nextUpdate: null };
  }
}

export function listJobs() {
  return Array.from(jobs.values())
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
    .slice(0, 30);
}

export function getJob(id) {
  return jobs.get(id) || null;
}

export function validateImageRef(imageName) {
  const cleaned = String(imageName || '').trim();
  if (!cleaned) {
    throw new Error('Image name is required');
  }
  if (!IMAGE_REF_REGEX.test(cleaned)) {
    throw new Error(
      'Invalid image reference. Use a valid Docker image name, tag, or ID (e.g. nginx:alpine).'
    );
  }
  return cleaned;
}

export function enqueueImageScan({
  imageName,
  ignoreUnfixed = false,
  skipDbUpdate = false,
  includeSecrets = true,
}) {
  const cleaned = validateImageRef(imageName);
  const job = createJobRecord({
    type: 'image',
    target: cleaned,
    options: { ignoreUnfixed, skipDbUpdate, includeSecrets },
  });
  jobQueue.push(job);
  processQueue();
  return job;
}

export function enqueueWorkspaceScan({
  ignoreUnfixed = false,
  skipDbUpdate = false,
} = {}) {
  const job = createJobRecord({
    type: 'workspace',
    target: `workspace:${WORKSPACE_DIR}`,
    options: { ignoreUnfixed, skipDbUpdate },
  });
  jobQueue.push(job);
  processQueue();
  return job;
}

export function enqueueDbUpdate() {
  const job = createJobRecord({
    type: 'db-update',
    target: 'trivy-vulnerability-db',
    options: {},
  });
  jobQueue.push(job);
  processQueue();
  return job;
}

function createJobRecord({ type, target, options }) {
  const id = crypto.randomUUID();
  const job = {
    id,
    type,
    target,
    options,
    status: 'queued',
    phase: 'Queued for scanner...',
    createdAt: new Date().toISOString(),
    startedAt: null,
    finishedAt: null,
    durationMs: 0,
    scanId: null,
    error: null,
    logs: [],
  };
  jobs.set(id, job);

  // Prune old finished jobs to keep memory bounded
  if (jobs.size > 60) {
    const oldest = Array.from(jobs.values())
      .filter((j) => j.status === 'completed' || j.status === 'failed')
      .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
    while (jobs.size > 40 && oldest.length > 0) {
      jobs.delete(oldest.shift().id);
    }
  }
  return job;
}

function appendLog(job, line) {
  const trimmed = String(line || '').trim();
  if (!trimmed) return;
  job.logs.push(trimmed);
  if (job.logs.length > 40) job.logs.shift();

  const lower = trimmed.toLowerCase();
  if (lower.includes('downloading') && lower.includes('db')) {
    job.phase = 'Updating Trivy vulnerability database...';
  } else if (lower.includes('detecting')) {
    job.phase = 'Analyzing packages & OS layers...';
  } else if (lower.includes('number of')) {
    job.phase = 'Evaluating CVEs and secrets...';
  }
}

async function processQueue() {
  if (activeRunning || jobQueue.length === 0) return;
  activeRunning = true;
  const job = jobQueue.shift();

  try {
    await executeJob(job);
  } catch (err) {
    job.status = 'failed';
    job.phase = 'Scan failed';
    job.error = err.message || String(err);
    job.finishedAt = new Date().toISOString();
    if (job.startedAt) {
      job.durationMs = Date.parse(job.finishedAt) - Date.parse(job.startedAt);
    }
  } finally {
    activeRunning = false;
    if (jobQueue.length > 0) {
      setImmediate(processQueue);
    }
  }
}

async function executeJob(job) {
  job.status = 'running';
  job.startedAt = new Date().toISOString();

  if (job.type === 'db-update') {
    job.phase = 'Downloading latest Trivy vulnerability DB...';
    await runTrivyProcess(
      ['image', '--download-db-only', '--cache-dir', TRIVY_CACHE_DIR],
      job
    );
    job.status = 'completed';
    job.phase = 'Vulnerability database updated';
    job.finishedAt = new Date().toISOString();
    job.durationMs = Date.parse(job.finishedAt) - Date.parse(job.startedAt);
    return;
  }

  const scanId = crypto.randomUUID();
  const reportPath = path.join(getReportsStoreDir(), `${scanId}.json`);
  const tmpPath = `${reportPath}.tmp`;

  const args = [];
  const dbCached = getTrivyDbStatus().cached;

  if (job.type === 'image') {
    job.phase = `Inspecting ${job.target} via Docker socket...`;
    args.push(
      'image',
      '--format',
      'json',
      '--list-all-pkgs',
      '--cache-dir',
      TRIVY_CACHE_DIR,
      '--scanners',
      job.options.includeSecrets ? 'vuln,secret' : 'vuln',
      '--output',
      tmpPath
    );
    if (job.options.ignoreUnfixed) {
      args.push('--ignore-unfixed');
    }
    if (job.options.skipDbUpdate && dbCached) {
      args.push('--skip-db-update');
    }
    args.push(job.target);
  } else if (job.type === 'workspace') {
    job.phase = `Scanning mounted workspace (${WORKSPACE_DIR})...`;
    args.push(
      'fs',
      '--format',
      'json',
      '--list-all-pkgs',
      '--cache-dir',
      TRIVY_CACHE_DIR,
      '--scanners',
      'vuln,secret,misconfig',
      '--output',
      tmpPath
    );
    if (job.options.ignoreUnfixed) {
      args.push('--ignore-unfixed');
    }
    if (job.options.skipDbUpdate && dbCached) {
      args.push('--skip-db-update');
    }
    args.push(WORKSPACE_DIR);
  }

  const startMs = Date.now();
  await runTrivyProcess(args, job);

  if (!fs.existsSync(tmpPath)) {
    throw new Error('Trivy finished without generating a JSON report file');
  }

  job.phase = 'Parsing report & saving history...';
  fs.renameSync(tmpPath, reportPath);
  const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8'));

  const dockerInspect =
    job.type === 'image' ? await inspectLocalImage(job.target) : null;

  const parsed = parseTrivyReport(raw, {
    imageName: job.target,
    dockerInspect,
  });

  const finishedAt = new Date().toISOString();
  const durationMs = Date.now() - startMs;

  const saved = saveParsedScan({
    id: scanId,
    parsed,
    reportPath,
    scannedAt: finishedAt,
    durationMs,
    source: 'ui',
    sourceFile: null,
  });

  job.scanId = saved.id;
  job.status = 'completed';
  job.phase = `Completed — ${saved.counts.total} vulnerabilities found`;
  job.finishedAt = finishedAt;
  job.durationMs = durationMs;
}

function runTrivyProcess(args, job) {
  return new Promise((resolve, reject) => {
    const child = spawn(TRIVY_BIN, args, {
      shell: false,
      env: {
        ...process.env,
        TRIVY_CACHE_DIR,
        TRIVY_NO_PROGRESS: 'true',
      },
    });

    let stderrBuf = '';
    const handleStream = (chunk) => {
      const text = chunk.toString('utf8');
      stderrBuf += text;
      for (const line of text.split(/\r?\n/)) {
        appendLog(job, line);
      }
    };

    child.stdout.on('data', handleStream);
    child.stderr.on('data', handleStream);

    child.on('error', (err) => {
      reject(new Error(`Failed to start trivy: ${err.message}`));
    });

    child.on('close', (code) => {
      if (code === 0) {
        resolve();
      } else {
        const lastErrorLines = stderrBuf
          .split(/\r?\n/)
          .filter((l) => l.trim())
          .slice(-5)
          .join(' | ');
        reject(
          new Error(
            lastErrorLines || `Trivy exited with status code ${code}`
          )
        );
      }
    });
  });
}

export function saveParsedScan({
  id = crypto.randomUUID(),
  parsed,
  reportPath,
  scannedAt = new Date().toISOString(),
  durationMs = 0,
  source = 'ui',
  sourceFile = null,
}) {
  const s = parsed.summary;
  const scanDate = scannedAt.slice(0, 10);

  const row = insertScan({
    id,
    image_name: s.imageName,
    artifact_type: s.artifactType,
    image_id: s.imageId,
    digest: s.digest,
    os_family: s.osFamily,
    os_name: s.osName,
    os_eosl: s.osEosl ? 1 : 0,
    arch: s.arch,
    size_bytes: s.sizeBytes || 0,
    scanned_at: scannedAt,
    scan_date: scanDate,
    duration_ms: durationMs,
    source,
    source_file: sourceFile,
    critical_count: s.counts.CRITICAL,
    high_count: s.counts.HIGH,
    medium_count: s.counts.MEDIUM,
    low_count: s.counts.LOW,
    unknown_count: s.counts.UNKNOWN,
    total_vulns: s.counts.total,
    fixable_count: s.counts.fixable,
    packages_count: s.counts.packages,
    secrets_count: s.counts.secrets,
    misconfig_count: s.counts.misconfigs,
    score: s.score,
    grade: s.grade,
    quality_gate: s.qualityGate,
    report_path: reportPath,
  });

  return formatScanMeta(row);
}
