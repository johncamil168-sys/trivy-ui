import { evaluateQualityGate, getQualityGateSettings } from './db.js';

const SEVERITY_ORDER = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1,
};

function normalizeSeverity(sev) {
  const upper = String(sev || 'UNKNOWN').toUpperCase();
  return SEVERITY_ORDER[upper] ? upper : 'UNKNOWN';
}

function extractCvss(vuln) {
  const cvssMap = vuln.CVSS || {};
  const source = vuln.SeveritySource;
  if (source && cvssMap[source]?.V3Score != null) {
    return {
      score: Number(cvssMap[source].V3Score),
      vector: cvssMap[source].V3Vector || '',
      source,
    };
  }
  if (cvssMap.nvd?.V3Score != null) {
    return {
      score: Number(cvssMap.nvd.V3Score),
      vector: cvssMap.nvd.V3Vector || '',
      source: 'nvd',
    };
  }
  let best = null;
  for (const [k, v] of Object.entries(cvssMap)) {
    const score = v?.V3Score ?? v?.V2Score;
    if (score != null && (!best || Number(score) > best.score)) {
      best = {
        score: Number(score),
        vector: v?.V3Vector || v?.V2Vector || '',
        source: k,
      };
    }
  }
  return best || { score: null, vector: '', source: source || '' };
}

function cleanLayerCommand(cmd) {
  if (!cmd) return 'Base layer';
  return cmd
    .replace(/^\/bin\/sh\s+-c\s+#\(nop\)\s+/i, '')
    .replace(/^RUN\s+\/bin\/sh\s+-c\s+/i, 'RUN ')
    .replace(/^\/bin\/sh\s+-c\s+/i, 'RUN ')
    .replace(/^cmd\s+\/S\s+\/C\s+/i, 'RUN ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function computeSecurityScore({
  critical,
  high,
  medium,
  low,
  secrets,
  misconfigs,
  osEosl,
}) {
  // Weighted logarithmic penalty so clean images score 100%, minor issues score 80-95%,
  // and heavy critical/secret exposure drops cleanly into warning/fail ranges.
  let penalty = 0;
  penalty += Math.min(55, critical * 18);
  penalty += Math.min(35, high * 6.5);
  penalty += Math.min(18, medium * 1.4);
  penalty += Math.min(8, low * 0.25);
  penalty += Math.min(40, secrets * 22);
  penalty += Math.min(15, misconfigs * 3);
  if (osEosl) penalty += 8;

  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  let grade = 'A';
  if (score >= 90 && critical === 0 && secrets === 0) grade = 'A';
  else if (score >= 75 && critical === 0 && secrets === 0) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 35) grade = 'D';
  else grade = 'F';

  return { score, grade };
}

export function parseTrivyReport(raw, options = {}) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid Trivy JSON payload');
  }

  const metadata = raw.Metadata || {};
  const imageConfig = metadata.ImageConfig || {};
  const osInfo = metadata.OS || {};
  const results = Array.isArray(raw.Results) ? raw.Results : [];
  const dockerInspect = options.dockerInspect || null;

  const artifactType = raw.ArtifactType || 'container_image';
  const imageName =
    options.imageName ||
    raw.ArtifactName ||
    metadata.RepoTags?.[0] ||
    'unknown-artifact';

  const digest =
    metadata.RepoDigests?.[0] ||
    dockerInspect?.RepoDigests?.[0] ||
    metadata.ImageID ||
    dockerInspect?.Id ||
    '';

  const imageId = metadata.ImageID || dockerInspect?.Id || '';
  const arch =
    [imageConfig.os || dockerInspect?.Os, imageConfig.architecture || dockerInspect?.Architecture]
      .filter(Boolean)
      .join('/') || '';

  const sizeBytes =
    metadata.Size ||
    dockerInspect?.Size ||
    (Array.isArray(metadata.Layers)
      ? metadata.Layers.reduce((acc, l) => acc + (l.Size || 0), 0)
      : 0);

  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };

  const vulnerabilities = [];
  const packagesMap = new Map();
  const secrets = [];
  const misconfigurations = [];
  const targets = [];

  // Map DiffID -> per-layer counts
  const layerStatsMap = new Map();
  const getLayerStats = (diffId) => {
    const key = diffId || '__unknown__';
    if (!layerStatsMap.has(key)) {
      layerStatsMap.set(key, {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        UNKNOWN: 0,
        total: 0,
        fixable: 0,
        packages: 0,
      });
    }
    return layerStatsMap.get(key);
  };

  // Track package remediation impact
  const remediationMap = new Map();
  const pkgVulnCountMap = new Map();

  for (const res of results) {
    const targetName = res.Target || imageName;
    const targetType = res.Type || '';
    const targetClass = res.Class || '';

    const targetCounts = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      UNKNOWN: 0,
      total: 0,
      packages: 0,
      secrets: 0,
      misconfigs: 0,
    };

    if (Array.isArray(res.Packages)) {
      targetCounts.packages = res.Packages.length;
      for (const pkg of res.Packages) {
        const diffId = pkg.Layer?.DiffID || '';
        const key = `${targetName}::${pkg.ID || `${pkg.Name}@${pkg.Version}`}`;
        if (!packagesMap.has(key)) {
          packagesMap.set(key, {
            id: pkg.ID || `${pkg.Name}@${pkg.Version}`,
            name: pkg.Name || '',
            version: pkg.Version || '',
            arch: pkg.Arch || '',
            target: targetName,
            type: targetType,
            analyzedBy: pkg.AnalyzedBy || targetType,
            licenses: Array.isArray(pkg.Licenses) ? pkg.Licenses : [],
            purl: pkg.Identifier?.PURL || '',
            layerDiffId: diffId,
            layerDigest: pkg.Layer?.Digest || '',
            vulnCount: 0,
            maxSeverity: null,
          });
          if (diffId) {
            getLayerStats(diffId).packages += 1;
          }
        }
      }
    }

    if (Array.isArray(res.Vulnerabilities)) {
      for (const v of res.Vulnerabilities) {
        const severity = normalizeSeverity(v.Severity);
        const cvss = extractCvss(v);
        const fixedVersion = v.FixedVersion || '';
        const fixable = Boolean(fixedVersion && fixedVersion.trim().length > 0);
        const diffId = v.Layer?.DiffID || '';
        const digestLayer = v.Layer?.Digest || '';

        counts[severity] += 1;
        targetCounts[severity] += 1;
        targetCounts.total += 1;

        if (diffId) {
          const ls = getLayerStats(diffId);
          ls[severity] += 1;
          ls.total += 1;
          if (fixable) ls.fixable += 1;
        }

        const vulnObj = {
          uid: `${v.VulnerabilityID}::${v.PkgID || v.PkgName}::${targetName}`,
          id: v.VulnerabilityID || 'UNKNOWN-CVE',
          pkgName: v.PkgName || '',
          pkgId: v.PkgID || `${v.PkgName}@${v.InstalledVersion || ''}`,
          installedVersion: v.InstalledVersion || '',
          fixedVersion,
          fixable,
          status: v.Status || (fixable ? 'fixed' : 'affected'),
          severity,
          cvssScore: cvss.score,
          cvssVector: cvss.vector,
          severitySource: cvss.source,
          title: v.Title || '',
          description: v.Description || '',
          primaryUrl: v.PrimaryURL || '',
          cweIds: Array.isArray(v.CweIDs) ? v.CweIDs : [],
          references: Array.isArray(v.References) ? v.References.slice(0, 8) : [],
          publishedDate: v.PublishedDate || '',
          lastModifiedDate: v.LastModifiedDate || '',
          dataSource: v.DataSource?.Name || '',
          target: targetName,
          targetType,
          targetClass,
          layerDiffId: diffId,
          layerDigest: digestLayer,
          purl: v.PkgIdentifier?.PURL || '',
        };

        vulnerabilities.push(vulnObj);

        const pkgKey = `${targetName}::${v.PkgID || `${v.PkgName}@${v.InstalledVersion}`}`;
        if (!pkgVulnCountMap.has(pkgKey)) {
          pkgVulnCountMap.set(pkgKey, { count: 0, maxSeverity: null });
        }
        const pvc = pkgVulnCountMap.get(pkgKey);
        pvc.count += 1;
        if (
          !pvc.maxSeverity ||
          SEVERITY_ORDER[severity] > SEVERITY_ORDER[pvc.maxSeverity]
        ) {
          pvc.maxSeverity = severity;
        }

        if (fixable) {
          const primaryFixed = fixedVersion.split(',')[0].trim();
          const remKey = `${targetType}::${v.PkgName}::${v.InstalledVersion}`;
          if (!remediationMap.has(remKey)) {
            remediationMap.set(remKey, {
              pkgName: v.PkgName,
              targetType,
              target: targetName,
              installedVersion: v.InstalledVersion || '',
              fixedVersion: primaryFixed,
              CRITICAL: 0,
              HIGH: 0,
              MEDIUM: 0,
              LOW: 0,
              UNKNOWN: 0,
              total: 0,
              cveIds: [],
            });
          }
          const rem = remediationMap.get(remKey);
          if (
            primaryFixed.localeCompare(rem.fixedVersion, undefined, {
              numeric: true,
              sensitivity: 'base',
            }) > 0
          ) {
            rem.fixedVersion = primaryFixed;
          }
          rem[severity] += 1;
          rem.total += 1;
          if (rem.cveIds.length < 10) rem.cveIds.push(vulnObj.id);
        }
      }
    }

    if (Array.isArray(res.Secrets)) {
      for (const sec of res.Secrets) {
        const severity = normalizeSeverity(sec.Severity);
        targetCounts.secrets += 1;
        secrets.push({
          ruleId: sec.RuleID || '',
          category: sec.Category || 'Secret',
          severity,
          title: sec.Title || sec.RuleID || 'Exposed secret',
          target: targetName,
          startLine: sec.StartLine || 0,
          endLine: sec.EndLine || 0,
          match: sec.Match || '',
          layerDiffId: sec.Layer?.DiffID || '',
        });
      }
    }

    if (Array.isArray(res.Misconfigurations)) {
      for (const m of res.Misconfigurations) {
        if (m.Status && m.Status.toUpperCase() === 'PASS') continue;
        const severity = normalizeSeverity(m.Severity);
        targetCounts.misconfigs += 1;
        misconfigurations.push({
          id: m.ID || m.AVDID || '',
          type: m.Type || targetType,
          severity,
          title: m.Title || '',
          description: m.Description || '',
          message: m.Message || '',
          resolution: m.Resolution || '',
          primaryUrl: m.PrimaryURL || '',
          target: targetName,
          status: m.Status || 'FAIL',
        });
      }
    }

    targets.push({
      target: targetName,
      type: targetType,
      class: targetClass,
      counts: targetCounts,
    });
  }

  // Merge vulnerability counts back onto packages
  for (const [pkgKey, pvc] of pkgVulnCountMap.entries()) {
    const pkg = packagesMap.get(pkgKey);
    if (pkg) {
      pkg.vulnCount = pvc.count;
      pkg.maxSeverity = pvc.maxSeverity;
    }
  }

  // Sort vulnerabilities: CRITICAL -> HIGH -> MEDIUM -> LOW -> UNKNOWN, then CVSS desc
  vulnerabilities.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const scoreDiff = (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
    if (scoreDiff !== 0) return scoreDiff;
    return a.id.localeCompare(b.id);
  });

  // Sort packages: vulnerable packages first, then alphabetically
  const packages = Array.from(packagesMap.values()).sort((a, b) => {
    const sevA = a.maxSeverity ? SEVERITY_ORDER[a.maxSeverity] : 0;
    const sevB = b.maxSeverity ? SEVERITY_ORDER[b.maxSeverity] : 0;
    if (sevB !== sevA) return sevB - sevA;
    if (b.vulnCount !== a.vulnCount) return b.vulnCount - a.vulnCount;
    return a.name.localeCompare(b.name);
  });

  // Sort top remediations by severity impact
  const remediations = Array.from(remediationMap.values())
    .sort((a, b) => {
      const weightA = a.CRITICAL * 1000 + a.HIGH * 100 + a.MEDIUM * 10 + a.LOW;
      const weightB = b.CRITICAL * 1000 + b.HIGH * 100 + b.MEDIUM * 10 + b.LOW;
      return weightB - weightA;
    })
    .slice(0, 25);

  // Build Image Layers mapping Docker ImageConfig.history + Metadata.Layers / DiffIDs
  const layers = buildLayersList(metadata, layerStatsMap);

  const totalVulns =
    counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW + counts.UNKNOWN;
  const fixableCount = vulnerabilities.filter((v) => v.fixable).length;
  const osEosl = Boolean(osInfo.EOSL);

  const { score, grade } = computeSecurityScore({
    critical: counts.CRITICAL,
    high: counts.HIGH,
    medium: counts.MEDIUM,
    low: counts.LOW,
    secrets: secrets.length,
    misconfigs: misconfigurations.length,
    osEosl,
  });

  const qualityGatePolicy = getQualityGateSettings();
  const qualityGate = evaluateQualityGate(
    {
      critical: counts.CRITICAL,
      high: counts.HIGH,
      secrets: secrets.length,
      eosl: osEosl,
    },
    qualityGatePolicy
  );

  return {
    summary: {
      imageName,
      artifactType,
      imageId,
      digest,
      repoTags: metadata.RepoTags || dockerInspect?.RepoTags || [],
      osFamily: osInfo.Family || '',
      osName: osInfo.Name || '',
      osEosl,
      arch,
      sizeBytes,
      createdAt: imageConfig.created || dockerInspect?.Created || '',
      counts: {
        ...counts,
        total: totalVulns,
        fixable: fixableCount,
        packages: packages.length,
        secrets: secrets.length,
        misconfigs: misconfigurations.length,
      },
      score,
      grade,
      qualityGate,
      qualityGatePolicy,
    },
    targets,
    layers,
    vulnerabilities,
    packages,
    secrets,
    misconfigurations,
    remediations,
  };
}

function buildLayersList(metadata, layerStatsMap) {
  const history = Array.isArray(metadata.ImageConfig?.history)
    ? metadata.ImageConfig.history
    : [];
  const metaLayers = Array.isArray(metadata.Layers) ? metadata.Layers : [];
  const diffIds = Array.isArray(metadata.DiffIDs)
    ? metadata.DiffIDs
    : Array.isArray(metadata.ImageConfig?.rootfs?.diff_ids)
      ? metadata.ImageConfig.rootfs.diff_ids
      : [];

  const layers = [];
  let nonEmptyIdx = 0;

  if (history.length > 0) {
    history.forEach((entry, idx) => {
      const emptyLayer = Boolean(entry.empty_layer);
      let diffId = '';
      let digest = '';
      let size = 0;

      if (!emptyLayer) {
        const ml = metaLayers[nonEmptyIdx];
        diffId = ml?.DiffID || diffIds[nonEmptyIdx] || '';
        digest = ml?.Digest || '';
        size = ml?.Size || 0;
        nonEmptyIdx += 1;
      }

      const stats = diffId
        ? layerStatsMap.get(diffId) || {
            CRITICAL: 0,
            HIGH: 0,
            MEDIUM: 0,
            LOW: 0,
            UNKNOWN: 0,
            total: 0,
            fixable: 0,
            packages: 0,
          }
        : {
            CRITICAL: 0,
            HIGH: 0,
            MEDIUM: 0,
            LOW: 0,
            UNKNOWN: 0,
            total: 0,
            fixable: 0,
            packages: 0,
          };

      layers.push({
        index: idx + 1,
        instruction: cleanLayerCommand(entry.created_by),
        rawInstruction: entry.created_by || '',
        created: entry.created || '',
        emptyLayer,
        diffId,
        digest,
        size,
        counts: stats,
      });
    });
  } else if (metaLayers.length > 0 || diffIds.length > 0) {
    const count = Math.max(metaLayers.length, diffIds.length);
    for (let i = 0; i < count; i++) {
      const ml = metaLayers[i];
      const diffId = ml?.DiffID || diffIds[i] || '';
      const stats = layerStatsMap.get(diffId) || {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        UNKNOWN: 0,
        total: 0,
        fixable: 0,
        packages: 0,
      };
      layers.push({
        index: i + 1,
        instruction: `Layer #${i + 1}`,
        rawInstruction: '',
        created: '',
        emptyLayer: false,
        diffId,
        digest: ml?.Digest || '',
        size: ml?.Size || 0,
        counts: stats,
      });
    }
  }

  return layers;
}

export function diffParsedReports(currentParsed, previousParsed) {
  const curMap = new Map(currentParsed.vulnerabilities.map((v) => [v.uid, v]));
  const prevMap = new Map(previousParsed.vulnerabilities.map((v) => [v.uid, v]));

  const added = [];
  const resolved = [];
  let persistingCount = 0;

  for (const [uid, v] of curMap.entries()) {
    if (!prevMap.has(uid)) added.push(v);
    else persistingCount += 1;
  }

  for (const [uid, v] of prevMap.entries()) {
    if (!curMap.has(uid)) resolved.push(v);
  }

  return {
    addedCount: added.length,
    resolvedCount: resolved.length,
    persistingCount,
    scoreDelta: currentParsed.summary.score - previousParsed.summary.score,
    countsDelta: {
      CRITICAL:
        currentParsed.summary.counts.CRITICAL -
        previousParsed.summary.counts.CRITICAL,
      HIGH:
        currentParsed.summary.counts.HIGH - previousParsed.summary.counts.HIGH,
      MEDIUM:
        currentParsed.summary.counts.MEDIUM -
        previousParsed.summary.counts.MEDIUM,
      LOW: currentParsed.summary.counts.LOW - previousParsed.summary.counts.LOW,
      total:
        currentParsed.summary.counts.total -
        previousParsed.summary.counts.total,
    },
    added,
    resolved,
  };
}

export function vulnerabilitiesToCsv(parsed) {
  const headers = [
    'CVE ID',
    'Severity',
    'CVSS v3',
    'Package',
    'Installed Version',
    'Fixed Version',
    'Fixable',
    'Status',
    'Target',
    'Title',
    'Primary URL',
  ];

  const escape = (val) => {
    const s = String(val ?? '');
    if (/[",\n\r]/.test(s)) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };

  const lines = [headers.join(',')];
  for (const v of parsed.vulnerabilities) {
    lines.push(
      [
        v.id,
        v.severity,
        v.cvssScore ?? '',
        v.pkgName,
        v.installedVersion,
        v.fixedVersion,
        v.fixable ? 'Yes' : 'No',
        v.status,
        v.target,
        v.title,
        v.primaryUrl,
      ]
        .map(escape)
        .join(',')
    );
  }
  return lines.join('\n');
}
