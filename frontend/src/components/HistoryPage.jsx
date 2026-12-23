import React from 'react';
import {
  Calendar,
  Clock,
  GitCompare,
  Play,
  Trash2,
} from 'lucide-react';
import {
  formatDateHeading,
  formatTimeShort,
  splitImageName,
} from '../api.js';
import {
  DeltaBadge,
  GradeBadge,
  QualityGatePill,
  SeverityBar,
} from './SeverityBar.jsx';

export function HistoryPage({
  days = [],
  images = [],
  selectedImageFilter = '',
  onChangeImageFilter,
  onOpenScan,
  onCompareScans,
  onRescanImage,
  onDeleteScan,
}) {
  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Scan History</h1>
          <p className="page-desc">
            Reports grouped by scan date and image. Click any run to view its snapshot.
          </p>
        </div>

        {images.length > 0 && (
          <select
            aria-label="Filter history by image"
            className="filter-input"
            style={{ width: 230, paddingLeft: 10 }}
            value={selectedImageFilter}
            onChange={(e) => onChangeImageFilter(e.target.value)}
          >
            <option value="">All Images ({images.length})</option>
            {images.map((img) => (
              <option key={img.imageName} value={img.imageName}>
                {img.imageName} ({img.scanCount})
              </option>
            ))}
          </select>
        )}
      </div>

      {days.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon">
              <Calendar size={24} />
            </div>
            <h3 style={{ margin: 0, color: 'var(--ink-primary)', fontSize: 15.5 }}>
              No scan history yet
            </h3>
            <p style={{ margin: 0, fontSize: 13 }}>
              Scan an image from the search bar above to record your first report.
            </p>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {days.map((day) => (
            <section key={day.date} className="card" style={{ overflow: 'hidden' }}>
              <div className="card-header" style={{ background: 'var(--bg-subtle)' }}>
                <div className="card-title">
                  <Calendar size={15} color="var(--accent)" />
                  <span>{formatDateHeading(day.date)}</span>
                </div>
                <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                  {day.images.length} image{day.images.length === 1 ? '' : 's'} ·{' '}
                  {day.totalScans} scan{day.totalScans === 1 ? '' : 's'}
                </span>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column' }}>
                {day.images.map((imgGroup, idx) => {
                  const { repo, tag } = splitImageName(imgGroup.imageName);
                  return (
                    <div
                      key={`${day.date}-${imgGroup.imageName}`}
                      style={{
                        padding: '14px 20px',
                        borderTop: idx > 0 ? '1px solid var(--border)' : 'none',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 12,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 14 }}>
                            {repo}
                          </span>
                          <span className="tag-chip">{tag}</span>
                        </div>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() =>
                            onRescanImage(
                              imgGroup.imageName,
                              imgGroup.latest.artifactType
                            )
                          }
                        >
                          <Play size={12} />
                          Re-scan
                        </button>
                      </div>

                      <div className="date-scan-rows">
                        {imgGroup.scans.map((scan) => (
                          <div
                            key={scan.id}
                            className="date-scan-row"
                            onClick={() => onOpenScan(scan.id)}
                          >
                            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                              <span
                                className="mono"
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  fontWeight: 600,
                                  fontSize: 12.5,
                                }}
                              >
                                <Clock size={13} color="var(--ink-muted)" />
                                {formatTimeShort(scan.scannedAt)}
                              </span>
                              <QualityGatePill status={scan.qualityGate} />
                              {scan.deltas && scan.deltas.totalVulns !== 0 && (
                                <DeltaBadge
                                  value={scan.deltas.totalVulns}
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
                                counts={scan.counts}
                                size="sm"
                                showUnknown={false}
                              />
                              <GradeBadge grade={scan.grade} size="sm" />

                              {scan.previousScanId && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  title="Compare with previous scan"
                                  onClick={() =>
                                    onCompareScans(scan.id, scan.previousScanId)
                                  }
                                >
                                  <GitCompare size={13} />
                                  Diff
                                </button>
                              )}

                              <button
                                type="button"
                                className="btn btn-danger-ghost btn-sm"
                                style={{ padding: '5px 7px' }}
                                title="Delete snapshot"
                                onClick={() => onDeleteScan(scan.id)}
                              >
                                <Trash2 size={13} />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}
