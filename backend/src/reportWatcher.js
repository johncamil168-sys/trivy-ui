import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getReportsStoreDir, getScanRowBySourceFile } from './db.js';
import { inspectLocalImage } from './dockerClient.js';
import { parseTrivyReport } from './reportParser.js';
import { saveParsedScan } from './trivyRunner.js';

const SHARED_REPORTS_DIR = process.env.REPORTS_DIR || '/reports';

export async function syncSharedReports() {
  const imported = [];
  const skipped = [];
  const errors = [];

  if (!fs.existsSync(SHARED_REPORTS_DIR)) {
    return { imported, skipped, errors, directory: SHARED_REPORTS_DIR };
  }

  const files = fs
    .readdirSync(SHARED_REPORTS_DIR)
    .filter((f) => f.endsWith('.json') && !f.startsWith('.'));

  for (const filename of files) {
    const fullPath = path.join(SHARED_REPORTS_DIR, filename);
    let stat;
    try {
      stat = fs.statSync(fullPath);
      if (!stat.isFile() || stat.size === 0) continue;
    } catch {
      continue;
    }

    const sourceKey = `${filename}:${stat.mtimeMs}:${stat.size}`;
    if (getScanRowBySourceFile(sourceKey)) {
      skipped.push(filename);
      continue;
    }

    try {
      const content = fs.readFileSync(fullPath, 'utf8');
      const raw = JSON.parse(content);
      if (!raw || (!raw.Results && !raw.ArtifactName && !raw.SchemaVersion)) {
        skipped.push(filename);
        continue;
      }

      const id = crypto.randomUUID();
      const storedPath = path.join(getReportsStoreDir(), `${id}.json`);
      fs.writeFileSync(storedPath, content);

      const dockerInspect =
        raw.ArtifactType === 'container_image' && raw.ArtifactName
          ? await inspectLocalImage(raw.ArtifactName)
          : null;

      const parsed = parseTrivyReport(raw, { dockerInspect });
      const scannedAt = raw.CreatedAt || stat.mtime.toISOString();

      const meta = saveParsedScan({
        id,
        parsed,
        reportPath: storedPath,
        scannedAt,
        durationMs: 0,
        source: 'cli',
        sourceFile: sourceKey,
      });

      imported.push({ filename, scanId: meta.id, imageName: meta.imageName });
    } catch (err) {
      errors.push({ filename, error: err.message });
    }
  }

  return { imported, skipped, errors, directory: SHARED_REPORTS_DIR };
}

export function startReportWatcher(intervalMs = 8000) {
  syncSharedReports().catch(() => {});
  const timer = setInterval(() => {
    syncSharedReports().catch(() => {});
  }, intervalMs);
  timer.unref();
  return timer;
}
