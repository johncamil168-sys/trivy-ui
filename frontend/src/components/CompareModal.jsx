import React from 'react';
import { X, ArrowRight, PlusCircle, CheckCircle2 } from 'lucide-react';
import { formatDateHeading, formatTimeShort } from '../api.js';
import { CvssSeverityChip, DeltaBadge } from './SeverityBar.jsx';

export function CompareModal({ data, onClose }) {
  if (!data) return null;
  const { current, previous, diff } = data;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3 className="card-title">Scan Comparison Diff</h3>
            <div className="card-subtitle mono" style={{ marginTop: 4 }}>
              {previous.scanDate} {formatTimeShort(previous.scannedAt)}{' '}
              <ArrowRight size={12} style={{ verticalAlign: 'middle' }} />{' '}
              {current.scanDate} {formatTimeShort(current.scannedAt)}
            </div>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="kpi-grid-4" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
            <div className="kpi-card">
              <div className="kpi-head">Score Delta</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="kpi-value" style={{ fontSize: 22 }}>
                  {current.score}%
                </span>
                <DeltaBadge value={diff.scoreDelta} suffix="pp" />
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-head">New CVEs</div>
              <div className="kpi-value" style={{ fontSize: 22, color: diff.addedCount > 0 ? 'var(--fail-ink)' : 'var(--ink-primary)' }}>
                +{diff.addedCount}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-head">Resolved CVEs</div>
              <div className="kpi-value" style={{ fontSize: 22, color: diff.resolvedCount > 0 ? 'var(--pass-ink)' : 'var(--ink-primary)' }}>
                -{diff.resolvedCount}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-head">Unchanged</div>
              <div className="kpi-value" style={{ fontSize: 22 }}>
                {diff.persistingCount}
              </div>
            </div>
          </div>

          {diff.added.length === 0 && diff.resolved.length === 0 ? (
            <div className="callout-banner callout-info">
              No CVE changes detected between these two scans of{' '}
              <strong className="mono">{current.imageName}</strong> (
              {formatDateHeading(previous.scanDate)} vs{' '}
              {formatDateHeading(current.scanDate)}).
            </div>
          ) : (
            <>
              {diff.added.length > 0 && (
                <div>
                  <h4
                    style={{
                      margin: '0 0 8px',
                      fontSize: 13.5,
                      color: 'var(--fail-ink)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                    }}
                  >
                    <PlusCircle size={15} />
                    Newly Introduced Vulnerabilities ({diff.added.length})
                  </h4>
                  <div className="card table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>CVE ID</th>
                          <th>Severity</th>
                          <th>Package</th>
                          <th>Fixed Version</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.added.slice(0, 50).map((v) => (
                          <tr key={v.uid}>
                            <td className="mono" style={{ fontWeight: 600 }}>
                              {v.id}
                            </td>
                            <td>
                              <CvssSeverityChip
                                severity={v.severity}
                                score={v.cvssScore}
                              />
                            </td>
                            <td className="mono">
                              {v.pkgName}@{v.installedVersion}
                            </td>
                            <td>
                              {v.fixable ? (
                                <span className="fix-badge">{v.fixedVersion}</span>
                              ) : (
                                <span className="no-fix-badge">No fix</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {diff.resolved.length > 0 && (
                <div>
                  <h4
                    style={{
                      margin: '0 0 8px',
                      fontSize: 13.5,
                      color: 'var(--pass-ink)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                    }}
                  >
                    <CheckCircle2 size={15} />
                    Resolved Vulnerabilities ({diff.resolved.length})
                  </h4>
                  <div className="card table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>CVE ID</th>
                          <th>Severity</th>
                          <th>Package</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.resolved.slice(0, 50).map((v) => (
                          <tr key={v.uid}>
                            <td className="mono" style={{ fontWeight: 600 }}>
                              {v.id}
                            </td>
                            <td>
                              <CvssSeverityChip
                                severity={v.severity}
                                score={v.cvssScore}
                              />
                            </td>
                            <td className="mono">
                              {v.pkgName}@{v.installedVersion}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        <div className="modal-footer">
          <button type="button" className="btn btn-primary btn-sm" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
