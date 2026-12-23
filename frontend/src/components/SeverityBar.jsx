import React from 'react';
import { CheckCircle2, AlertTriangle, XCircle } from 'lucide-react';

const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const LABELS = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  UNKNOWN: 'Unknown',
};
const SHORT = {
  CRITICAL: 'C',
  HIGH: 'H',
  MEDIUM: 'M',
  LOW: 'L',
  UNKNOWN: 'U',
};

export function SeverityBar({
  counts = {},
  size = 'md',
  showUnknown = true,
  keys = null,
  onSelectSeverity = null,
}) {
  const activeKeys = keys || (showUnknown ? ORDER : ORDER.slice(0, 4));
  return (
    <div
      className="sev-bar"
      role="group"
      aria-label="Vulnerabilities by severity"
    >
      {activeKeys.map((sev) => {
        const val = Number(counts[sev] || 0);
        const interactive = Boolean(onSelectSeverity && val > 0);
        const Tag = interactive ? 'button' : 'span';
        return (
          <Tag
            key={sev}
            type={interactive ? 'button' : undefined}
            title={
              interactive
                ? `${LABELS[sev]}: ${val} — click to filter CVEs`
                : `${LABELS[sev]}: ${val}`
            }
            className={`sev-seg ${size === 'sm' ? 'sm' : ''} ${val > 0 ? sev : 'zero'} ${interactive ? 'interactive' : ''}`}
            onClick={interactive ? () => onSelectSeverity(sev) : undefined}
          >
            {val}
          </Tag>
        );
      })}
    </div>
  );
}

export function GradeBadge({ grade = 'A', size = 'md' }) {
  return (
    <span
      className={`grade-circle ${size} grade-${grade}`}
      title={`Security Grade ${grade}`}
    >
      {grade}
    </span>
  );
}

export function QualityGatePill({ status = 'passed' }) {
  if (status === 'failed') {
    return (
      <span className="gate-pill gate-failed">
        <XCircle size={13} />
        Failed
      </span>
    );
  }
  if (status === 'warning') {
    return (
      <span className="gate-pill gate-warning">
        <AlertTriangle size={13} />
        Warning
      </span>
    );
  }
  return (
    <span className="gate-pill gate-passed">
      <CheckCircle2 size={13} />
      Passed
    </span>
  );
}

export function CvssSeverityChip({ severity = 'UNKNOWN', score = null }) {
  const sev = String(severity || 'UNKNOWN').toUpperCase();
  return (
    <span
      className="sev-chip"
      title={`${LABELS[sev] || sev}${score != null ? ` · CVSS ${score.toFixed(1)}` : ''}`}
    >
      <span
        className="tabular"
        style={{ minWidth: 26, textAlign: 'right', color: 'var(--ink-primary)' }}
      >
        {score != null ? score.toFixed(1) : '—'}
      </span>
      <span className={`sev-dot-badge ${sev}`}>{SHORT[sev] || 'U'}</span>
    </span>
  );
}

export function DeltaBadge({ value, invertGood = false, suffix = '' }) {
  if (value === null || value === undefined || value === 0) {
    return <span className="delta-pill delta-neutral">0{suffix}</span>;
  }
  const positive = value > 0;
  const isGood = invertGood ? !positive : positive;
  return (
    <span className={`delta-pill ${isGood ? 'delta-good' : 'delta-bad'}`}>
      {positive ? `+${value}` : value}
      {suffix}
    </span>
  );
}
