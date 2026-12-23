import React from 'react';

export function ScoreGauge({ score = 100, size = 94 }) {
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const cx = size / 2;
  const cy = size / 2;
  // 270 degree arc (Escape style)
  const startAngle = 135;
  const sweep = 270;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));

  const polar = (deg) => {
    const rad = (deg * Math.PI) / 180;
    return {
      x: cx + radius * Math.cos(rad),
      y: cy + radius * Math.sin(rad),
    };
  };

  const describeArc = (startDeg, endDeg) => {
    const start = polar(startDeg);
    const end = polar(endDeg);
    const largeArc = endDeg - startDeg > 180 ? 1 : 0;
    return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${radius.toFixed(2)} ${radius.toFixed(2)} 0 ${largeArc} 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
  };

  const endDeg = startAngle + (sweep * clamped) / 100;
  const color =
    clamped >= 85
      ? '#0d9488'
      : clamped >= 65
        ? '#2563eb'
        : clamped >= 45
          ? '#ea580c'
          : '#dc2626';

  const knob = polar(endDeg);

  return (
    <div style={{ position: 'relative', width: size, height: size, flexShrink: 0 }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <path
          d={describeArc(startAngle, startAngle + sweep)}
          fill="none"
          stroke="#e2e8f0"
          strokeWidth={stroke}
          strokeLinecap="round"
        />
        {clamped > 0 && (
          <path
            d={describeArc(startAngle, endDeg)}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
          />
        )}
        <circle
          cx={knob.x}
          cy={knob.y}
          r={4.2}
          fill="#ffffff"
          stroke={color}
          strokeWidth={2.5}
        />
      </svg>
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          paddingTop: 4,
        }}
      >
        <span
          className="tabular"
          style={{
            fontSize: size * 0.255,
            fontWeight: 800,
            color: 'var(--ink-primary)',
            lineHeight: 1,
            letterSpacing: '-0.03em',
          }}
        >
          {clamped}%
        </span>
        <span style={{ fontSize: 10.5, color: 'var(--ink-muted)', marginTop: 3, fontWeight: 500 }}>
          Security
        </span>
      </div>
    </div>
  );
}

export function MetricRing({ percent = 0, color = '#0d9488', size = 40 }) {
  const stroke = 4.5;
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
  const offset = circ - (clamped / 100) * circ;

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={{ flexShrink: 0 }}>
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke="#e2e8f0"
        strokeWidth={stroke}
      />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={color}
        strokeWidth={stroke}
        strokeDasharray={circ}
        strokeDashoffset={offset}
        strokeLinecap="round"
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
      />
    </svg>
  );
}

export function Sparkline({
  values = [],
  width = 112,
  height = 38,
  color = '#0d9488',
  idSuffix = 'spark',
}) {
  if (!values || values.length === 0) {
    return (
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
        <line
          x1="4"
          y1={height / 2}
          x2={width - 4}
          y2={height / 2}
          stroke="#cbd5e1"
          strokeWidth="1.5"
          strokeDasharray="3 3"
        />
      </svg>
    );
  }

  const pts = values.length === 1 ? [values[0], values[0]] : values;
  const min = Math.min(...pts);
  const max = Math.max(...pts);
  const range = max - min || 1;
  const padX = 4;
  const padY = 5;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  const coords = pts.map((v, i) => ({
    x: padX + (i / (pts.length - 1)) * innerW,
    y: padY + innerH - ((v - min) / range) * innerH,
  }));

  const linePath = coords
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');

  const areaPath = `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${height} L ${coords[0].x.toFixed(1)} ${height} Z`;
  const gradId = `spark-grad-${idSuffix}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} style={{ flexShrink: 0 }}>
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.22" />
          <stop offset="100%" stopColor={color} stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path
        d={linePath}
        fill="none"
        stroke={color}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle
        cx={coords[coords.length - 1].x}
        cy={coords[coords.length - 1].y}
        r="2.8"
        fill={color}
      />
    </svg>
  );
}
