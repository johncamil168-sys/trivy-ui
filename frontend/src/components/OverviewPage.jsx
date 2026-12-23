import React, { useMemo, useState } from 'react';
import {
  Calendar,
  ChevronDown,
  ChevronRight,
  Clock,
  Play,
  ShieldCheck,
  Trash2,
  ChevronsUpDown,
} from 'lucide-react';
import {
  formatBytes,
  formatDateHeading,
  formatRelativeTime,
  formatTimeShort,
  splitImageName,
} from '../api.js';
import {
  GradeBadge,
  QualityGatePill,
  SeverityBar,
} from './SeverityBar.jsx';

export function OverviewPage({
  images = [],
  localImages = [],
  onOpenScan,
  onRescanImage,
  onBatchScan,
  onDeleteImage,
}) {
  const [expandedImages, setExpandedImages] = useState({});
  const [filterQuery, setFilterQuery] = useState('');

  const toggleExpand = (imageName) => {
    setExpandedImages((prev) => ({
      ...prev,
      [imageName]: !prev[imageName],
    }));
  };

  const totals = useMemo(() => {
    let critical = 0;
    let high = 0;
    let fixable = 0;
    let totalVulns = 0;
    let totalScans = 0;

    for (const img of images) {
      const c = img.latest.counts;
      critical += c.CRITICAL;
      high += c.HIGH;
      fixable += c.fixable;
      totalVulns += c.total;
      totalScans += img.scanCount;
    }

    return {
      imageCount: images.length,
      totalScans,
      critical,
      high,
      fixable,
      totalVulns,
    };
  }, [images]);

  const filteredImages = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    if (!q) return images;
    return images.filter((img) => img.imageName.toLowerCase().includes(q));
  }, [images, filterQuery]);

  const allExpanded =
    filteredImages.length > 0 &&
    filteredImages.every((img) => Boolean(expandedImages[img.imageName]));

  const toggleAllDates = () => {
    const next = {};
    if (!allExpanded) {
      for (const img of filteredImages) {
        next[img.imageName] = true;
      }
    }
    setExpandedImages(next);
  };

  const scannedSet = useMemo(
    () => new Set(images.map((i) => i.imageName)),
    [images]
  );

  const unscannedLocal = useMemo(
    () => localImages.filter((l) => !scannedSet.has(l.name)),
    [localImages, scannedSet]
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Images</h1>
          <p className="page-desc">
            Select a scanned image to inspect vulnerabilities, or search any local image above to scan.
          </p>
        </div>

        {/* Quiet 3-stat summary strip */}
        <div className="minimal-stat-strip">
          <div className="minimal-stat">
            <span className="minimal-stat-val tabular">{totals.imageCount}</span>
            <span className="minimal-stat-lbl">
              Scanned ({totals.totalScans} run{totals.totalScans === 1 ? '' : 's'})
            </span>
          </div>
          <div className="minimal-stat-divider" />
          <div className="minimal-stat">
            <span
              className="minimal-stat-val tabular"
              style={{
                color:
                  totals.critical + totals.high > 0
                    ? 'var(--sev-high)'
                    : 'var(--pass-ink)',
              }}
            >
              {totals.critical + totals.high}
            </span>
            <span className="minimal-stat-lbl">Critical &amp; High</span>
          </div>
          <div className="minimal-stat-divider" />
          <div className="minimal-stat">
            <span className="minimal-stat-val tabular">{totals.fixable}</span>
            <span className="minimal-stat-lbl">Fixable CVEs</span>
          </div>
        </div>
      </div>

      {/* Scanned Images List */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {images.length > 0 && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <h2 className="section-heading">
                Scanned Reports ({filteredImages.length})
              </h2>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={toggleAllDates}
              >
                <ChevronsUpDown size={13} />
                {allExpanded ? 'Collapse Dates' : 'Show Dates'}
              </button>
            </div>

            {images.length > 2 && (
              <input
                type="text"
                className="filter-input"
                style={{ width: 220, paddingLeft: 10 }}
                placeholder="Filter images..."
                value={filterQuery}
                onChange={(e) => setFilterQuery(e.target.value)}
              />
            )}
          </div>
        )}

        {images.length === 0 ? (
          <div className="card">
            <div className="empty-state">
              <div className="empty-icon">
                <ShieldCheck size={24} />
              </div>
              <h3 style={{ margin: '2px 0 0', color: 'var(--ink-primary)', fontSize: 15.5 }}>
                No scans yet
              </h3>
              <p style={{ margin: 0, maxWidth: 420, fontSize: 13 }}>
                Search for a local Docker image above or click <strong>Scan</strong> on any local image below.
              </p>
            </div>
          </div>
        ) : filteredImages.length === 0 ? (
          <div className="card">
            <div className="empty-state" style={{ padding: '28px 20px' }}>
              <div>No scanned images match &ldquo;{filterQuery}&rdquo;.</div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setFilterQuery('')}
              >
                Clear filter
              </button>
            </div>
          </div>
        ) : (
          filteredImages.map((img) => {
            const { repo, tag } = splitImageName(img.imageName);
            const isExpanded = Boolean(expandedImages[img.imageName]);
            const latest = img.latest;

            return (
              <div key={img.imageName} className="image-group-card">
                <div className="image-group-top">
                  <div className="image-identity">
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      style={{ padding: 5 }}
                      title={isExpanded ? 'Hide scan dates' : 'Show scan dates'}
                      onClick={() => toggleExpand(img.imageName)}
                    >
                      {isExpanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                    </button>

                    <div className="image-avatar">
                      {repo.slice(0, 2).toUpperCase()}
                    </div>

                    <div style={{ minWidth: 0 }}>
                      <button
                        type="button"
                        className="image-name-btn"
                        onClick={() => onOpenScan(latest.id)}
                      >
                        <span className="mono">{repo}</span>
                        <span className="tag-chip">{tag}</span>
                        <QualityGatePill status={latest.qualityGate} />
                      </button>
                      <div className="image-meta-line">
                        {latest.osFamily && (
                          <span>
                            {latest.osFamily} {latest.osName}
                          </span>
                        )}
                        {latest.sizeBytes > 0 && <span>{formatBytes(latest.sizeBytes)}</span>}
                        <button
                          type="button"
                          className="inline-history-link"
                          onClick={() => toggleExpand(img.imageName)}
                        >
                          <Calendar size={12} />
                          {img.scanCount} scan{img.scanCount === 1 ? '' : 's'}
                        </button>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                          <Clock size={12} />
                          {formatRelativeTime(latest.scannedAt)}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="image-group-metrics">
                    <SeverityBar counts={latest.counts} showUnknown={false} />
                    <GradeBadge grade={latest.grade} />
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onOpenScan(latest.id)}
                      >
                        Report
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        title="Re-scan image"
                        onClick={() => onRescanImage(img.imageName, img.artifactType)}
                      >
                        <Play size={12} />
                        Scan
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger-ghost btn-sm"
                        style={{ padding: '6px 7px' }}
                        title="Delete image history"
                        onClick={() => onDeleteImage(img.imageName)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                </div>

                {isExpanded && (
                  <div className="image-history-drawer">
                    {img.dateGroups.map((group) => (
                      <div key={group.date}>
                        <div className="date-bucket-header">
                          <Calendar size={13} color="var(--accent)" />
                          <span>{formatDateHeading(group.date)}</span>
                        </div>
                        <div className="date-scan-rows">
                          {group.scans.map((scan) => (
                            <div
                              key={scan.id}
                              className="date-scan-row"
                              onClick={() => onOpenScan(scan.id)}
                              role="button"
                              tabIndex={0}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') onOpenScan(scan.id);
                              }}
                            >
                              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                                <span className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                                  {formatTimeShort(scan.scannedAt)}
                                </span>
                                <QualityGatePill status={scan.qualityGate} />
                              </div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                                <span
                                  style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}
                                  className="tabular"
                                >
                                  <strong>{scan.counts.total}</strong> CVEs ·{' '}
                                  <strong>{scan.counts.fixable}</strong> fixable
                                </span>
                                <SeverityBar
                                  counts={scan.counts}
                                  size="sm"
                                  showUnknown={false}
                                />
                                <GradeBadge grade={scan.grade} size="sm" />
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>

      {/* Unscanned Local Docker Images */}
      {unscannedLocal.length > 0 && (
        <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
            }}
          >
            <h2 className="section-heading">
              Local Images Ready to Scan ({unscannedLocal.length})
            </h2>
            {unscannedLocal.length > 1 && onBatchScan && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onBatchScan(unscannedLocal.map((i) => i.name))}
              >
                <Play size={12} />
                Scan All ({unscannedLocal.length})
              </button>
            )}
          </div>

          <div className="local-images-grid">
            {unscannedLocal.slice(0, 12).map((img) => (
              <div key={`${img.name}-${img.shortId}`} className="local-image-tile">
                <div style={{ minWidth: 0 }}>
                  <div
                    className="mono"
                    style={{
                      fontWeight: 600,
                      fontSize: 13,
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                    title={img.name}
                  >
                    {img.repository}
                    <span style={{ color: 'var(--accent)' }}>:{img.tag}</span>
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 2 }}>
                    <span className="mono">{img.shortId}</span> · {formatBytes(img.size)}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onRescanImage(img.name, 'container_image')}
                >
                  <Play size={12} />
                  Scan
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
