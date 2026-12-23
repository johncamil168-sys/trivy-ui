import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Calendar,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FileSpreadsheet,
  GitCompare,
  KeyRound,
  Layers,
  Package,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import {
  formatBytes,
  formatDateHeading,
  formatRelativeTime,
  formatTimeShort,
  shortDigest,
  splitImageName,
} from '../api.js';
import { ScoreGauge } from './Charts.jsx';
import {
  CvssSeverityChip,
  DeltaBadge,
  GradeBadge,
  QualityGatePill,
  SeverityBar,
} from './SeverityBar.jsx';

function buildFixCommand(rem) {
  const type = String(rem.targetType || '').toLowerCase();
  const pkg = rem.pkgName;
  const ver = rem.fixedVersion;
  if (type === 'alpine') return `apk upgrade --no-cache ${pkg}`;
  if (type === 'debian' || type === 'ubuntu') {
    return `apt-get update && apt-get install --only-upgrade -y ${pkg}`;
  }
  if (
    type === 'redhat' ||
    type === 'centos' ||
    type === 'rocky' ||
    type === 'alma' ||
    type === 'fedora'
  ) {
    return `dnf upgrade -y ${pkg}`;
  }
  if (type === 'npm' || type === 'yarn' || type === 'pnpm') {
    return `npm install ${pkg}@${ver}`;
  }
  if (
    type === 'pip' ||
    type === 'poetry' ||
    type === 'pipenv' ||
    type === 'python-pkg'
  ) {
    return `pip install "${pkg}>=${ver}"`;
  }
  if (type === 'gomod' || type === 'gobinary') {
    return `go get ${pkg}@v${ver.replace(/^v/, '')}`;
  }
  if (type === 'cargo') return `cargo update -p ${pkg}`;
  return `Upgrade ${pkg} to ${ver}`;
}

function buildAllFixesSnippet(remediations) {
  if (!remediations.length) return '';
  const byType = new Map();
  for (const r of remediations) {
    const t = String(r.targetType || 'os').toLowerCase();
    if (!byType.has(t)) byType.set(t, []);
    byType.get(t).push(r);
  }
  const lines = [];
  for (const [type, list] of byType.entries()) {
    const names = list.map((r) => r.pkgName).join(' ');
    if (type === 'alpine') {
      lines.push(`RUN apk upgrade --no-cache ${names}`);
    } else if (type === 'debian' || type === 'ubuntu') {
      lines.push(
        `RUN apt-get update && apt-get install --only-upgrade -y ${names} && rm -rf /var/lib/apt/lists/*`
      );
    } else if (type === 'npm' || type === 'yarn' || type === 'pnpm') {
      lines.push(
        `npm install ${list.map((r) => `${r.pkgName}@${r.fixedVersion}`).join(' ')}`
      );
    } else if (type === 'pip' || type === 'poetry' || type === 'python-pkg') {
      lines.push(
        `pip install ${list.map((r) => `"${r.pkgName}>=${r.fixedVersion}"`).join(' ')}`
      );
    } else {
      for (const r of list) {
        lines.push(`# ${buildFixCommand(r)}`);
      }
    }
  }
  return lines.join('\n');
}

export function ReportDetailPage({
  detail,
  activeSubTab = 'vulns',
  onChangeSubTab,
  onBackOverview,
  onOpenScan,
  onRescan,
  onCompareScans,
  onToast,
}) {
  const { scan, previousScan, report, historyByDate = [] } = detail;
  const {
    summary,
    layers = [],
    vulnerabilities = [],
    packages = [],
    secrets = [],
    remediations = [],
    targets = [],
  } = report;
  const { repo, tag } = splitImageName(scan.imageName);

  const [rightTab, setRightTab] = useState('vulns');
  const [showLayers, setShowLayers] = useState(true);
  const [selectedLayerDiff, setSelectedLayerDiff] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [sevFilters, setSevFilters] = useState([]);
  const [fixableOnly, setFixableOnly] = useState(false);
  const [targetFilter, setTargetFilter] = useState('all');
  const [expandedCve, setExpandedCve] = useState(null);
  const [visibleLimit, setVisibleLimit] = useState(100);
  const [copiedKey, setCopiedKey] = useState('');

  const copyText = async (text, key, label) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      onToast?.(label || 'Copied to clipboard', 'success');
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      onToast?.('Unable to access clipboard', 'error');
    }
  };

  const toggleSev = (sev) => {
    setSevFilters((prev) =>
      prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]
    );
    setVisibleLimit(100);
  };

  const jumpToSeverity = (sev) => {
    setSelectedLayerDiff(null);
    setSearchQuery('');
    setFixableOnly(false);
    setSevFilters([sev]);
    setRightTab('vulns');
    onChangeSubTab('vulns');
  };

  const applyPreset = (preset) => {
    setVisibleLimit(100);
    if (preset === 'all') {
      setSevFilters([]);
      setFixableOnly(false);
    } else if (preset === 'urgent') {
      setSevFilters(['CRITICAL', 'HIGH']);
      setFixableOnly(false);
    } else if (preset === 'fixable') {
      setSevFilters([]);
      setFixableOnly(true);
    }
  };

  const resetFilters = () => {
    setSelectedLayerDiff(null);
    setSearchQuery('');
    setSevFilters([]);
    setFixableOnly(false);
    setTargetFilter('all');
    setVisibleLimit(100);
  };

  const hasActiveFilters =
    selectedLayerDiff !== null ||
    searchQuery.trim() !== '' ||
    sevFilters.length > 0 ||
    fixableOnly ||
    targetFilter !== 'all';

  const filteredVulns = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return vulnerabilities.filter((v) => {
      if (selectedLayerDiff && v.layerDiffId !== selectedLayerDiff) return false;
      if (sevFilters.length > 0 && !sevFilters.includes(v.severity)) return false;
      if (fixableOnly && !v.fixable) return false;
      if (targetFilter !== 'all' && v.target !== targetFilter) return false;
      if (q) {
        const hay = `${v.id} ${v.pkgName} ${v.installedVersion} ${v.fixedVersion} ${v.title} ${v.cweIds.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    vulnerabilities,
    selectedLayerDiff,
    sevFilters,
    fixableOnly,
    targetFilter,
    searchQuery,
  ]);

  const filteredPackages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return packages.filter((p) => {
      if (selectedLayerDiff && p.layerDiffId !== selectedLayerDiff) return false;
      if (targetFilter !== 'all' && p.target !== targetFilter) return false;
      if (q) {
        const hay = `${p.name} ${p.version} ${p.type} ${p.licenses.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [packages, selectedLayerDiff, targetFilter, searchQuery]);

  const historyFlat = useMemo(() => {
    const list = [];
    for (const day of historyByDate) {
      for (const imgG of day.images) {
        for (const s of imgG.scans) {
          list.push(s);
        }
      }
    }
    return list.sort((a, b) => Date.parse(a.scannedAt) - Date.parse(b.scannedAt));
  }, [historyByDate]);

  const totalScansForImage = historyFlat.length;
  const latestScanId =
    historyFlat.length > 0 ? historyFlat[historyFlat.length - 1].id : scan.id;
  const isHistoricalSnapshot = latestScanId !== scan.id;

  const activePreset =
    sevFilters.length === 0 && !fixableOnly
      ? 'all'
      : sevFilters.length === 2 &&
          sevFilters.includes('CRITICAL') &&
          sevFilters.includes('HIGH') &&
          !fixableOnly
        ? 'urgent'
        : sevFilters.length === 0 && fixableOnly
          ? 'fixable'
          : 'custom';

  return (
    <>
      {/* Breadcrumb */}
      <nav className="breadcrumb" aria-label="Breadcrumb">
        <button type="button" onClick={onBackOverview}>
          Images
        </button>
        <span>/</span>
        <span className="mono">{repo}</span>
        <span>/</span>
        <span className="mono" style={{ color: 'var(--ink-primary)', fontWeight: 600 }}>
          {tag}
        </span>
      </nav>

      {/* Historical Snapshot Notice */}
      {isHistoricalSnapshot && (
        <div
          className="callout-banner callout-info"
          style={{ justifyContent: 'space-between', alignItems: 'center' }}
        >
          <div>
            <strong>Historical Snapshot:</strong> {formatDateHeading(scan.scanDate)} at{' '}
            <span className="mono">{formatTimeShort(scan.scannedAt)}</span>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onCompareScans(latestScanId, scan.id)}
            >
              <GitCompare size={13} />
              Diff vs Latest
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onOpenScan(latestScanId)}
            >
              Latest Scan
            </button>
          </div>
        </div>
      )}

      {/* Single Clean Unified Report Header */}
      <section className="report-hero-card">
        <div className="report-hero-top">
          <div className="report-hero-id">
            <ScoreGauge score={summary.score} size={78} />
            <div style={{ minWidth: 0 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h1 className="page-title mono" style={{ fontSize: 20 }}>
                  {scan.imageName}
                </h1>
                <QualityGatePill status={summary.qualityGate} />
                {summary.osEosl && (
                  <span className="tag-chip" style={{ color: 'var(--warn-ink)', background: 'var(--warn-bg)', borderColor: '#fde68a' }}>
                    EOSL OS
                  </span>
                )}
              </div>
              <div className="image-meta-line" style={{ marginTop: 5 }}>
                {summary.osFamily && (
                  <span>
                    {summary.osFamily} {summary.osName}
                    {summary.arch ? ` · ${summary.arch}` : ''}
                  </span>
                )}
                {summary.sizeBytes > 0 && <span>{formatBytes(summary.sizeBytes)}</span>}
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <Clock size={12} />
                  {formatRelativeTime(scan.scannedAt)}
                </span>
                {(summary.digest || summary.imageId) && (
                  <span className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: 11.5 }}>
                    {shortDigest(summary.digest || summary.imageId)}
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      style={{ padding: 2 }}
                      title="Copy full digest"
                      onClick={() =>
                        copyText(
                          summary.digest || summary.imageId,
                          'digest',
                          'Copied digest'
                        )
                      }
                    >
                      {copiedKey === 'digest' ? (
                        <Check size={12} color="var(--pass-ink)" />
                      ) : (
                        <Copy size={12} />
                      )}
                    </button>
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="report-hero-actions">
            {previousScan && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onCompareScans(scan.id, previousScan.id)}
              >
                <GitCompare size={13} />
                Diff
              </button>
            )}
            <a
              className="btn btn-secondary btn-sm"
              href={`/api/scans/${encodeURIComponent(scan.id)}/csv`}
              download
            >
              <FileSpreadsheet size={13} />
              CSV
            </a>
            <a
              className="btn btn-secondary btn-sm"
              href={`/api/scans/${encodeURIComponent(scan.id)}/raw`}
              download
            >
              <Download size={13} />
              JSON
            </a>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onRescan(scan.imageName, scan.artifactType)}
            >
              <Play size={12} />
              Re-scan
            </button>
          </div>
        </div>

        {/* Compact Summary Strip (no duplicated cards) */}
        <div className="meta-strip">
          <div className="meta-stat">
            <span className="meta-label">Severity (click to filter)</span>
            <SeverityBar
              counts={summary.counts}
              showUnknown={false}
              onSelectSeverity={jumpToSeverity}
            />
          </div>

          <div className="meta-stat">
            <span className="meta-label">Vulnerabilities</span>
            <span className="meta-val tabular">
              {summary.counts.total}
              {previousScan &&
                summary.counts.total - previousScan.counts.total !== 0 && (
                  <DeltaBadge
                    value={summary.counts.total - previousScan.counts.total}
                    invertGood
                  />
                )}
            </span>
          </div>

          <div className="meta-stat">
            <span className="meta-label">Fixable</span>
            <span className="meta-val tabular">
              {summary.counts.fixable}
              {remediations.length > 0 && (
                <span style={{ fontWeight: 500, color: 'var(--ink-muted)', fontSize: 12 }}>
                  ({remediations.length} pkg{remediations.length === 1 ? '' : 's'})
                </span>
              )}
            </span>
          </div>

          <div className="meta-stat">
            <span className="meta-label">Packages</span>
            <span className="meta-val tabular">{summary.counts.packages}</span>
          </div>

          <div className="meta-stat">
            <span className="meta-label">Layers</span>
            <span className="meta-val tabular">{layers.length}</span>
          </div>

          {secrets.length > 0 && (
            <div className="meta-stat">
              <span className="meta-label">Secrets</span>
              <span className="meta-val tabular" style={{ color: 'var(--fail-ink)' }}>
                {secrets.length}
              </span>
            </div>
          )}
        </div>
      </section>

      {/* Clean 3-Tab Switcher (Vulnerabilities First) */}
      <div className="tabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeSubTab === 'vulns'}
          className={`tab-btn ${activeSubTab === 'vulns' ? 'active' : ''}`}
          onClick={() => onChangeSubTab('vulns')}
        >
          <ShieldAlert size={15} />
          Vulnerabilities &amp; Layers
          <span className="tab-count">{vulnerabilities.length}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeSubTab === 'upgrades'}
          className={`tab-btn ${activeSubTab === 'upgrades' ? 'active' : ''}`}
          onClick={() => onChangeSubTab('upgrades')}
        >
          <Wrench size={15} />
          Fixes &amp; Alerts
          <span className="tab-count">{remediations.length + secrets.length}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeSubTab === 'history'}
          className={`tab-btn ${activeSubTab === 'history' ? 'active' : ''}`}
          onClick={() => onChangeSubTab('history')}
        >
          <Calendar size={15} />
          Date History
          <span className="tab-count">{totalScansForImage}</span>
        </button>
      </div>

      {/* ==================== TAB 1 (DEFAULT): VULNERABILITIES & LAYERS ==================== */}
      {activeSubTab === 'vulns' && (
        <div className={layers.length > 0 && showLayers ? 'scout-split' : ''}>
          {layers.length > 0 && showLayers && (
            <aside className="layers-panel" aria-label="Image layers">
              <div className="card-header" style={{ padding: '11px 14px' }}>
                <div className="card-title" style={{ fontSize: 13.5 }}>
                  <Layers size={14} color="var(--accent)" />
                  Layers ({layers.length})
                </div>
                {selectedLayerDiff && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setSelectedLayerDiff(null)}
                  >
                    All
                  </button>
                )}
              </div>
              <div className="layers-list">
                <button
                  type="button"
                  className={`layer-row ${selectedLayerDiff === null ? 'selected' : ''}`}
                  onClick={() => setSelectedLayerDiff(null)}
                >
                  <div className="layer-row-top">
                    <span style={{ fontWeight: 700, fontSize: 12.5 }}>
                      All Layers
                    </span>
                    <span className="layer-size">{formatBytes(summary.sizeBytes)}</span>
                  </div>
                  <SeverityBar
                    counts={summary.counts}
                    size="sm"
                    showUnknown={false}
                  />
                </button>

                {layers.map((layer) => {
                  const isSelected =
                    Boolean(layer.diffId) && selectedLayerDiff === layer.diffId;
                  return (
                    <button
                      key={`${layer.index}-${layer.diffId}`}
                      type="button"
                      disabled={!layer.diffId}
                      className={`layer-row ${isSelected ? 'selected' : ''}`}
                      style={!layer.diffId ? { opacity: 0.6, cursor: 'default' } : undefined}
                      onClick={() => {
                        if (!layer.diffId) return;
                        setSelectedLayerDiff((prev) =>
                          prev === layer.diffId ? null : layer.diffId
                        );
                        setVisibleLimit(100);
                      }}
                      title={layer.rawInstruction || layer.instruction}
                    >
                      <div className="layer-row-top">
                        <span className="layer-idx">{layer.index}</span>
                        <span className="layer-cmd">{layer.instruction}</span>
                        <span className="layer-size">
                          {layer.emptyLayer ? '0 B' : formatBytes(layer.size)}
                        </span>
                      </div>
                      {!layer.emptyLayer && (
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                          }}
                        >
                          <SeverityBar
                            counts={layer.counts}
                            size="sm"
                            showUnknown={false}
                          />
                          {layer.counts.packages > 0 && (
                            <span style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                              {layer.counts.packages} pkgs
                            </span>
                          )}
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            </aside>
          )}

          {/* Main Vulnerabilities & Packages Panel */}
          <div className="card" style={{ overflow: 'hidden' }}>
            <div
              className="tabs-bar"
              style={{
                padding: '0 14px',
                justifyContent: 'space-between',
                background: 'var(--bg-surface)',
              }}
            >
              <div style={{ display: 'flex', gap: 4 }}>
                <button
                  type="button"
                  className={`tab-btn ${rightTab === 'vulns' ? 'active' : ''}`}
                  onClick={() => setRightTab('vulns')}
                >
                  Vulnerabilities
                  <span className="tab-count">{filteredVulns.length}</span>
                </button>
                <button
                  type="button"
                  className={`tab-btn ${rightTab === 'packages' ? 'active' : ''}`}
                  onClick={() => setRightTab('packages')}
                >
                  <Package size={14} />
                  Packages
                  <span className="tab-count">{filteredPackages.length}</span>
                </button>
              </div>

              {layers.length > 0 && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setShowLayers((v) => !v)}
                >
                  <Layers size={13} />
                  {showLayers ? 'Hide Layers' : 'Show Layers'}
                </button>
              )}
            </div>

            {/* Clean Filter Bar */}
            <div className="filter-bar">
              <div className="filter-input-wrap">
                <Search size={14} />
                <input
                  type="text"
                  className="filter-input"
                  placeholder={
                    rightTab === 'vulns'
                      ? 'Filter CVE, package, or title...'
                      : 'Filter packages...'
                  }
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setVisibleLimit(100);
                  }}
                />
              </div>

              {rightTab === 'vulns' && (
                <>
                  <div className="quick-presets">
                    <button
                      type="button"
                      className={`preset-pill ${activePreset === 'all' ? 'active' : ''}`}
                      onClick={() => applyPreset('all')}
                    >
                      All
                    </button>
                    <button
                      type="button"
                      className={`preset-pill ${activePreset === 'urgent' ? 'active' : ''}`}
                      onClick={() => applyPreset('urgent')}
                    >
                      Critical &amp; High
                    </button>
                    <button
                      type="button"
                      className={`preset-pill ${activePreset === 'fixable' ? 'active' : ''}`}
                      onClick={() => applyPreset('fixable')}
                    >
                      Fixable
                    </button>
                  </div>

                  <div className="sev-filter-pills">
                    {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        className={`sev-filter-btn ${sevFilters.includes(sev) ? `active ${sev}` : ''}`}
                        onClick={() => toggleSev(sev)}
                      >
                        {sev[0]}
                        <span className="tabular" style={{ opacity: 0.85 }}>
                          {summary.counts[sev]}
                        </span>
                      </button>
                    ))}
                  </div>
                </>
              )}

              {targets.length > 1 && (
                <select
                  aria-label="Filter by target"
                  className="filter-input"
                  style={{ width: 170, paddingLeft: 10 }}
                  value={targetFilter}
                  onChange={(e) => setTargetFilter(e.target.value)}
                >
                  <option value="all">All Targets</option>
                  {targets.map((t) => (
                    <option key={t.target} value={t.target}>
                      {t.target} ({t.counts.total})
                    </option>
                  ))}
                </select>
              )}

              {hasActiveFilters && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={resetFilters}
                >
                  <RotateCcw size={13} />
                  Reset
                </button>
              )}
            </div>

            {rightTab === 'vulns' ? (
              filteredVulns.length === 0 ? (
                <div className="empty-state">
                  <ShieldCheck size={26} color="var(--pass-ink)" />
                  <div style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
                    {vulnerabilities.length === 0
                      ? 'No vulnerabilities found'
                      : 'No matching vulnerabilities'}
                  </div>
                  {hasActiveFilters && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={resetFilters}
                    >
                      Reset filters
                    </button>
                  )}
                </div>
              ) : (
                <>
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th style={{ width: 28 }}></th>
                          <th>CVE ID</th>
                          <th>Severity</th>
                          <th>Fix Version</th>
                          <th>Package</th>
                          <th>Installed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredVulns.slice(0, visibleLimit).map((v) => {
                          const isOpen = expandedCve === v.uid;
                          const fixCmd = v.fixable
                            ? buildFixCommand({
                                pkgName: v.pkgName,
                                fixedVersion: v.fixedVersion,
                                targetType: v.targetType,
                              })
                            : '';
                          return (
                            <React.Fragment key={v.uid}>
                              <tr
                                className="clickable-row"
                                onClick={() =>
                                  setExpandedCve(isOpen ? null : v.uid)
                                }
                              >
                                <td style={{ paddingRight: 0 }}>
                                  {isOpen ? (
                                    <ChevronDown size={15} color="var(--accent)" />
                                  ) : (
                                    <ChevronRight size={15} color="var(--ink-muted)" />
                                  )}
                                </td>
                                <td className="mono" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                                  {v.id}
                                </td>
                                <td>
                                  <CvssSeverityChip
                                    severity={v.severity}
                                    score={v.cvssScore}
                                  />
                                </td>
                                <td>
                                  {v.fixable ? (
                                    <span className="fix-badge">{v.fixedVersion}</span>
                                  ) : (
                                    <span className="no-fix-badge">No fix</span>
                                  )}
                                </td>
                                <td className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                                  {v.pkgName}
                                </td>
                                <td className="mono" style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
                                  {v.installedVersion}
                                </td>
                              </tr>

                              {isOpen && (
                                <tr className="expanded-row">
                                  <td colSpan={6}>
                                    <div className="cve-detail-grid">
                                      <div>
                                        <div style={{ fontWeight: 700, fontSize: 14, color: 'var(--ink-primary)' }}>
                                          {v.title || v.id}
                                        </div>
                                        <p className="cve-desc">
                                          {v.description ||
                                            'No description provided.'}
                                        </p>
                                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                          {v.cweIds.map((cwe) => (
                                            <span key={cwe} className="tag-chip">
                                              {cwe}
                                            </span>
                                          ))}
                                          {v.primaryUrl && (
                                            <a
                                              href={v.primaryUrl}
                                              target="_blank"
                                              rel="noreferrer"
                                              className="btn btn-secondary btn-sm"
                                            >
                                              Advisory <ExternalLink size={12} />
                                            </a>
                                          )}
                                        </div>
                                      </div>

                                      <div
                                        style={{
                                          background: '#ffffff',
                                          border: '1px solid var(--border)',
                                          borderRadius: 'var(--radius-sm)',
                                          padding: 12,
                                          display: 'flex',
                                          flexDirection: 'column',
                                          gap: 8,
                                          fontSize: 12,
                                        }}
                                      >
                                        <div>
                                          <span className="meta-label">Remediation</span>
                                          <div style={{ marginTop: 4, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                            {v.fixable ? (
                                              <>
                                                <span className="fix-badge">
                                                  {v.pkgName} → {v.fixedVersion}
                                                </span>
                                                <button
                                                  type="button"
                                                  className="btn btn-secondary btn-sm"
                                                  style={{ padding: '2px 7px', fontSize: 11 }}
                                                  onClick={() =>
                                                    copyText(
                                                      fixCmd,
                                                      `cve-${v.uid}`,
                                                      `Copied: ${fixCmd}`
                                                    )
                                                  }
                                                >
                                                  {copiedKey === `cve-${v.uid}` ? (
                                                    <Check size={11} color="var(--pass-ink)" />
                                                  ) : (
                                                    <Copy size={11} />
                                                  )}
                                                  Copy
                                                </button>
                                              </>
                                            ) : (
                                              <span className="no-fix-badge">
                                                No patch published yet
                                              </span>
                                            )}
                                          </div>
                                        </div>
                                        {v.cvssVector && (
                                          <div>
                                            <span className="meta-label">CVSS Vector</span>
                                            <div className="mono" style={{ fontSize: 11, wordBreak: 'break-all', marginTop: 2 }}>
                                              {v.cvssVector}
                                            </div>
                                          </div>
                                        )}
                                        {v.publishedDate && (
                                          <div>
                                            <span className="meta-label">Published</span>
                                            <div style={{ marginTop: 2 }}>
                                              {v.publishedDate.slice(0, 10)}
                                            </div>
                                          </div>
                                        )}
                                      </div>
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  {filteredVulns.length > visibleLimit && (
                    <div style={{ padding: 12, textAlign: 'center', borderTop: '1px solid var(--border)' }}>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => setVisibleLimit((n) => n + 100)}
                      >
                        Load more ({filteredVulns.length - visibleLimit} remaining)
                      </button>
                    </div>
                  )}
                </>
              )
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Version</th>
                      <th>Type</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredPackages.slice(0, visibleLimit).map((pkg) => (
                      <tr
                        key={`${pkg.target}-${pkg.id}`}
                        className={pkg.vulnCount > 0 ? 'clickable-row' : undefined}
                        onClick={() => {
                          if (pkg.vulnCount > 0) {
                            setSearchQuery(pkg.name);
                            setRightTab('vulns');
                          }
                        }}
                      >
                        <td className="mono" style={{ fontWeight: 600 }}>
                          {pkg.name}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {pkg.version}
                        </td>
                        <td>
                          <span className="tag-chip">{pkg.type || pkg.analyzedBy || 'pkg'}</span>
                        </td>
                        <td>
                          {pkg.vulnCount > 0 ? (
                            <span className="sev-chip">
                              <span className={`sev-dot-badge ${pkg.maxSeverity || 'UNKNOWN'}`}>
                                {pkg.vulnCount}
                              </span>
                            </span>
                          ) : (
                            <span className="gate-pill gate-passed">Clean</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 2: FIXES & ALERTS ==================== */}
      {activeSubTab === 'upgrades' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {summary.osEosl && (
            <div className="callout-banner callout-warn">
              <AlertTriangle size={17} style={{ flexShrink: 0, marginTop: 1 }} />
              <div>
                <strong>End-of-Service-Life Base OS:</strong>{' '}
                <span className="mono">
                  {summary.osFamily} {summary.osName}
                </span>{' '}
                no longer receives security updates. Consider upgrading your base image tag.
              </div>
            </div>
          )}

          {secrets.length > 0 && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">
                  <KeyRound size={15} color="var(--sev-high)" />
                  Exposed Secrets ({secrets.length})
                </h2>
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Title</th>
                      <th>File</th>
                      <th>Lines</th>
                    </tr>
                  </thead>
                  <tbody>
                    {secrets.map((sec, idx) => (
                      <tr key={`${sec.ruleId}-${idx}`}>
                        <td>
                          <CvssSeverityChip severity={sec.severity} />
                        </td>
                        <td style={{ fontWeight: 600 }}>{sec.title}</td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {sec.target}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          L{sec.startLine}–{sec.endLine}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">
                  Recommended Package Upgrades ({remediations.length})
                </h2>
                <p className="card-subtitle">
                  Upgrade these packages to resolve fixable CVEs. Click any row to inspect its CVEs.
                </p>
              </div>
              {remediations.length > 0 && (
                <button
                  type="button"
                  className="btn btn-teal btn-sm"
                  onClick={() =>
                    copyText(
                      buildAllFixesSnippet(remediations),
                      'all-fixes',
                      `Copied upgrade command for ${remediations.length} packages`
                    )
                  }
                >
                  {copiedKey === 'all-fixes' ? <Check size={13} /> : <Copy size={13} />}
                  Copy All Fixes
                </button>
              )}
            </div>

            {remediations.length === 0 ? (
              <div className="empty-state" style={{ padding: '32px 20px' }}>
                <ShieldCheck size={24} color="var(--pass-ink)" />
                <div>
                  {summary.counts.total === 0
                    ? 'No upgrades needed — zero vulnerabilities found.'
                    : 'No upstream package upgrades available for the open CVEs.'}
                </div>
              </div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Upgrade Path</th>
                      <th>CVEs Fixed</th>
                      <th>Impact</th>
                      <th style={{ width: 90 }}>Command</th>
                    </tr>
                  </thead>
                  <tbody>
                    {remediations.map((rem) => {
                      const cmd = buildFixCommand(rem);
                      const rowKey = `rem-${rem.pkgName}-${rem.installedVersion}`;
                      return (
                        <tr
                          key={rowKey}
                          className="clickable-row"
                          onClick={() => {
                            setSearchQuery(rem.pkgName);
                            setFixableOnly(true);
                            setRightTab('vulns');
                            onChangeSubTab('vulns');
                          }}
                        >
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {rem.pkgName}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            <span style={{ color: 'var(--ink-muted)' }}>
                              {rem.installedVersion}
                            </span>{' '}
                            <ArrowRight
                              size={12}
                              style={{ verticalAlign: 'middle', color: 'var(--teal)' }}
                            />{' '}
                            <span className="fix-badge">{rem.fixedVersion}</span>
                          </td>
                          <td className="tabular" style={{ fontWeight: 700 }}>
                            {rem.total}
                          </td>
                          <td>
                            <SeverityBar
                              counts={rem}
                              size="sm"
                              showUnknown={false}
                            />
                          </td>
                          <td onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              title={`Copy: ${cmd}`}
                              onClick={() => copyText(cmd, rowKey, `Copied: ${cmd}`)}
                            >
                              {copiedKey === rowKey ? (
                                <Check size={12} color="var(--pass-ink)" />
                              ) : (
                                <Copy size={12} />
                              )}
                              Copy
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 3: PER-IMAGE DATE HISTORY ==================== */}
      {activeSubTab === 'history' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {historyByDate.map((day) => {
            const group = day.images[0];
            if (!group) return null;
            return (
              <div key={day.date} className="card" style={{ overflow: 'hidden' }}>
                <div className="card-header" style={{ background: 'var(--bg-subtle)' }}>
                  <div className="card-title">
                    <Calendar size={14} color="var(--accent)" />
                    {formatDateHeading(day.date)}
                  </div>
                  <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                    {group.scans.length} scan{group.scans.length === 1 ? '' : 's'}
                  </span>
                </div>
                <div
                  className="card-body"
                  style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 14 }}
                >
                  {group.scans.map((s) => {
                    const isCurrent = s.id === scan.id;
                    return (
                      <div
                        key={s.id}
                        className="date-scan-row"
                        style={
                          isCurrent
                            ? {
                                borderColor: 'var(--accent)',
                                background: 'var(--accent-soft)',
                              }
                            : undefined
                        }
                        onClick={() => !isCurrent && onOpenScan(s.id)}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 12.5 }}>
                            {formatTimeShort(s.scannedAt)}
                          </span>
                          {isCurrent && (
                            <span
                              className="gate-pill"
                              style={{ background: 'var(--accent)', color: '#fff' }}
                            >
                              Viewing
                            </span>
                          )}
                          <QualityGatePill status={s.qualityGate} />
                          {s.deltas && s.deltas.totalVulns !== 0 && (
                            <DeltaBadge
                              value={s.deltas.totalVulns}
                              invertGood
                              suffix=" CVEs"
                            />
                          )}
                        </div>

                        <div
                          style={{ display: 'flex', alignItems: 'center', gap: 10 }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <SeverityBar
                            counts={s.counts}
                            size="sm"
                            showUnknown={false}
                          />
                          <GradeBadge grade={s.grade} size="sm" />
                          {!isCurrent && (
                            <>
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => onCompareScans(scan.id, s.id)}
                              >
                                <GitCompare size={13} />
                                Diff
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => onOpenScan(s.id)}
                              >
                                Open
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
