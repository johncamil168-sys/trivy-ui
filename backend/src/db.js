import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = process.env.DATA_DIR || '/data';
const REPORTS_STORE_DIR = path.join(DATA_DIR, 'reports');
const DB_PATH = path.join(DATA_DIR, 'trivy-ui.db');

fs.mkdirSync(REPORTS_STORE_DIR, { recursive: true });

export const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    image_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL DEFAULT 'container_image',
    image_id TEXT DEFAULT '',
    digest TEXT DEFAULT '',
    os_family TEXT DEFAULT '',
    os_name TEXT DEFAULT '',
    os_eosl INTEGER DEFAULT 0,
    arch TEXT DEFAULT '',
    size_bytes INTEGER DEFAULT 0,
    scanned_at TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    duration_ms INTEGER DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'ui',
    source_file TEXT,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    unknown_count INTEGER DEFAULT 0,
    total_vulns INTEGER DEFAULT 0,
    fixable_count INTEGER DEFAULT 0,
    packages_count INTEGER DEFAULT 0,
    secrets_count INTEGER DEFAULT 0,
    misconfig_count INTEGER DEFAULT 0,
    score INTEGER DEFAULT 100,
    grade TEXT DEFAULT 'A',
    quality_gate TEXT DEFAULT 'passed',
    report_path TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_scans_image_date
    ON scans(image_name, scanned_at DESC);

  CREATE INDEX IF NOT EXISTS idx_scans_date
    ON scans(scan_date DESC, scanned_at DESC);

  CREATE UNIQUE INDEX IF NOT EXISTS idx_scans_source_file
    ON scans(source_file) WHERE source_file IS NOT NULL;

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

export const DEFAULT_QUALITY_GATE = {
  maxCritical: 0,
  maxHigh: 5,
  maxSecrets: 0,
  failOnEosl: false,
};

export function getReportsStoreDir() {
  return REPORTS_STORE_DIR;
}

export function getQualityGateSettings() {
  const row = db
    .prepare('SELECT value FROM settings WHERE key = ?')
    .get('quality_gate');
  if (!row) return { ...DEFAULT_QUALITY_GATE };
  try {
    return { ...DEFAULT_QUALITY_GATE, ...JSON.parse(row.value) };
  } catch {
    return { ...DEFAULT_QUALITY_GATE };
  }
}

export function updateQualityGateSettings(next) {
  const merged = {
    maxCritical: Math.max(0, Number.isFinite(Number(next.maxCritical)) ? Number(next.maxCritical) : DEFAULT_QUALITY_GATE.maxCritical),
    maxHigh: Math.max(0, Number.isFinite(Number(next.maxHigh)) ? Number(next.maxHigh) : DEFAULT_QUALITY_GATE.maxHigh),
    maxSecrets: Math.max(0, Number.isFinite(Number(next.maxSecrets)) ? Number(next.maxSecrets) : DEFAULT_QUALITY_GATE.maxSecrets),
    failOnEosl: Boolean(next.failOnEosl),
  };

  db.prepare(
    `INSERT INTO settings (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`
  ).run('quality_gate', JSON.stringify(merged));

  // Re-evaluate quality_gate column across stored scans for immediate consistency
  const allScans = db
    .prepare(
      'SELECT id, critical_count, high_count, secrets_count, os_eosl FROM scans'
    )
    .all();

  const updateStmt = db.prepare('UPDATE scans SET quality_gate = ? WHERE id = ?');
  for (const s of allScans) {
    const gate = evaluateQualityGate(
      {
        critical: s.critical_count,
        high: s.high_count,
        secrets: s.secrets_count,
        eosl: Boolean(s.os_eosl),
      },
      merged
    );
    updateStmt.run(gate, s.id);
  }

  return merged;
}

export function evaluateQualityGate(
  { critical = 0, high = 0, secrets = 0, eosl = false },
  policy = getQualityGateSettings()
) {
  if (critical > policy.maxCritical || secrets > policy.maxSecrets) {
    return 'failed';
  }
  if (policy.failOnEosl && eosl) {
    return 'failed';
  }
  if (high > policy.maxHigh) {
    return 'warning';
  }
  return 'passed';
}

export function insertScan(scan) {
  const stmt = db.prepare(`
    INSERT INTO scans (
      id, image_name, artifact_type, image_id, digest,
      os_family, os_name, os_eosl, arch, size_bytes,
      scanned_at, scan_date, duration_ms, source, source_file,
      critical_count, high_count, medium_count, low_count, unknown_count,
      total_vulns, fixable_count, packages_count, secrets_count, misconfig_count,
      score, grade, quality_gate, report_path
    ) VALUES (
      @id, @image_name, @artifact_type, @image_id, @digest,
      @os_family, @os_name, @os_eosl, @arch, @size_bytes,
      @scanned_at, @scan_date, @duration_ms, @source, @source_file,
      @critical_count, @high_count, @medium_count, @low_count, @unknown_count,
      @total_vulns, @fixable_count, @packages_count, @secrets_count, @misconfig_count,
      @score, @grade, @quality_gate, @report_path
    )
  `);
  stmt.run(scan);
  return getScanRowById(scan.id);
}

export function getScanRowById(id) {
  return db.prepare('SELECT * FROM scans WHERE id = ?').get(id) || null;
}

export function getScanRowBySourceFile(sourceFile) {
  return (
    db.prepare('SELECT * FROM scans WHERE source_file = ?').get(sourceFile) ||
    null
  );
}

export function getPreviousScanRow(imageName, scannedAt, excludeId) {
  return (
    db
      .prepare(
        `SELECT * FROM scans
         WHERE image_name = ? AND id != ? AND scanned_at <= ?
         ORDER BY scanned_at DESC
         LIMIT 1`
      )
      .get(imageName, excludeId, scannedAt) || null
  );
}

export function getLatestScanByImageMap() {
  const rows = db
    .prepare(
      `SELECT s.* FROM scans s
       INNER JOIN (
         SELECT image_name, MAX(scanned_at) AS max_ts
         FROM scans
         GROUP BY image_name
       ) latest ON s.image_name = latest.image_name AND s.scanned_at = latest.max_ts
       ORDER BY s.scanned_at DESC`
    )
    .all();

  const map = new Map();
  for (const r of rows) {
    if (!map.has(r.image_name)) {
      map.set(r.image_name, r);
    }
  }
  return map;
}

export function listImagesSummary() {
  const allRows = db
    .prepare('SELECT * FROM scans ORDER BY scanned_at DESC')
    .all();

  const byImage = new Map();
  for (const row of allRows) {
    if (!byImage.has(row.image_name)) {
      byImage.set(row.image_name, []);
    }
    byImage.get(row.image_name).push(row);
  }

  const summaries = [];
  for (const [imageName, scans] of byImage.entries()) {
    const latest = scans[0];
    const previous = scans[1] || null;

    // Group scans by scan_date
    const dateGroupsMap = new Map();
    for (const s of scans) {
      if (!dateGroupsMap.has(s.scan_date)) {
        dateGroupsMap.set(s.scan_date, []);
      }
      dateGroupsMap.get(s.scan_date).push(formatScanMeta(s));
    }

    const dateGroups = Array.from(dateGroupsMap.entries()).map(
      ([date, items]) => ({
        date,
        count: items.length,
        scans: items,
      })
    );

    // Sparkline points (oldest to newest, up to 12 scans)
    const trend = scans
      .slice(0, 12)
      .reverse()
      .map((s) => ({
        id: s.id,
        date: s.scan_date,
        scannedAt: s.scanned_at,
        score: s.score,
        totalVulns: s.total_vulns,
        critical: s.critical_count,
        high: s.high_count,
      }));

    summaries.push({
      imageName,
      artifactType: latest.artifact_type,
      latest: formatScanMeta(latest),
      previous: previous ? formatScanMeta(previous) : null,
      deltas: previous
        ? {
            score: latest.score - previous.score,
            totalVulns: latest.total_vulns - previous.total_vulns,
            critical: latest.critical_count - previous.critical_count,
            high: latest.high_count - previous.high_count,
          }
        : null,
      scanCount: scans.length,
      datesCount: dateGroups.length,
      dateGroups,
      trend,
    });
  }

  return summaries;
}

export function listHistoryGroupedByDate(imageFilter = '') {
  const rows = imageFilter
    ? db
        .prepare(
          'SELECT * FROM scans WHERE image_name = ? ORDER BY scanned_at DESC'
        )
        .all(imageFilter)
    : db.prepare('SELECT * FROM scans ORDER BY scanned_at DESC').all();

  // Compute per-image previous scan for delta indicators
  const allPerImage = new Map();
  for (const r of rows) {
    if (!allPerImage.has(r.image_name)) allPerImage.set(r.image_name, []);
    allPerImage.get(r.image_name).push(r);
  }

  const prevById = new Map();
  for (const scans of allPerImage.values()) {
    for (let i = 0; i < scans.length; i++) {
      prevById.set(scans[i].id, scans[i + 1] || null);
    }
  }

  const dateMap = new Map();
  for (const row of rows) {
    if (!dateMap.has(row.scan_date)) {
      dateMap.set(row.scan_date, {
        date: row.scan_date,
        totalScans: 0,
        imagesMap: new Map(),
      });
    }
    const dayBucket = dateMap.get(row.scan_date);
    dayBucket.totalScans += 1;

    if (!dayBucket.imagesMap.has(row.image_name)) {
      dayBucket.imagesMap.set(row.image_name, []);
    }

    const prev = prevById.get(row.id);
    const meta = formatScanMeta(row);
    meta.previousScanId = prev ? prev.id : null;
    meta.deltas = prev
      ? {
          score: row.score - prev.score,
          totalVulns: row.total_vulns - prev.total_vulns,
          critical: row.critical_count - prev.critical_count,
          high: row.high_count - prev.high_count,
        }
      : null;

    dayBucket.imagesMap.get(row.image_name).push(meta);
  }

  return Array.from(dateMap.values()).map((bucket) => ({
    date: bucket.date,
    totalScans: bucket.totalScans,
    imageCount: bucket.imagesMap.size,
    images: Array.from(bucket.imagesMap.entries()).map(([imageName, scans]) => ({
      imageName,
      latest: scans[0],
      scanCount: scans.length,
      scans,
    })),
  }));
}

export function deleteScanById(id) {
  const row = getScanRowById(id);
  if (!row) return false;
  db.prepare('DELETE FROM scans WHERE id = ?').run(id);
  try {
    if (row.report_path && fs.existsSync(row.report_path)) {
      fs.unlinkSync(row.report_path);
    }
  } catch {
    // ignore cleanup error
  }
  return true;
}

export function deleteImageHistory(imageName) {
  const rows = db
    .prepare('SELECT id, report_path FROM scans WHERE image_name = ?')
    .all(imageName);
  db.prepare('DELETE FROM scans WHERE image_name = ?').run(imageName);
  for (const r of rows) {
    try {
      if (r.report_path && fs.existsSync(r.report_path)) {
        fs.unlinkSync(r.report_path);
      }
    } catch {
      // ignore cleanup error
    }
  }
  return rows.length;
}

export function formatScanMeta(row) {
  return {
    id: row.id,
    imageName: row.image_name,
    artifactType: row.artifact_type,
    imageId: row.image_id,
    digest: row.digest,
    osFamily: row.os_family,
    osName: row.os_name,
    osEosl: Boolean(row.os_eosl),
    arch: row.arch,
    sizeBytes: row.size_bytes,
    scannedAt: row.scanned_at,
    scanDate: row.scan_date,
    durationMs: row.duration_ms,
    source: row.source,
    sourceFile: row.source_file,
    counts: {
      CRITICAL: row.critical_count,
      HIGH: row.high_count,
      MEDIUM: row.medium_count,
      LOW: row.low_count,
      UNKNOWN: row.unknown_count,
      total: row.total_vulns,
      fixable: row.fixable_count,
      packages: row.packages_count,
      secrets: row.secrets_count,
      misconfigs: row.misconfig_count,
    },
    score: row.score,
    grade: row.grade,
    qualityGate: row.quality_gate,
  };
}
