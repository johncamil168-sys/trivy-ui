async function request(url, options = {}) {
  const res = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  const isJson = res.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await res.json() : null;

  if (!res.ok) {
    const msg = data?.error || `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  getSystemStatus: () => request('/api/system/status'),
  searchDockerImages: (q = '') =>
    request(`/api/docker/images?q=${encodeURIComponent(q)}`),
  listImages: () => request('/api/images'),
  getHistory: (image = '') =>
    request(
      image ? `/api/history?image=${encodeURIComponent(image)}` : '/api/history'
    ),
  getScanDetail: (id) => request(`/api/scans/${encodeURIComponent(id)}`),
  compareScans: (id, otherId) =>
    request(
      `/api/scans/${encodeURIComponent(id)}/compare/${encodeURIComponent(otherId)}`
    ),
  startScan: (payload) =>
    request('/api/scans', { method: 'POST', body: JSON.stringify(payload) }),
  importReport: (report, imageName) =>
    request('/api/scans/import', {
      method: 'POST',
      body: JSON.stringify({ report, imageName }),
    }),
  syncCliReports: () => request('/api/reports/sync', { method: 'POST' }),
  updateTrivyDb: () => request('/api/system/update-db', { method: 'POST' }),
  listJobs: () => request('/api/jobs'),
  deleteScan: (id) =>
    request(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  deleteImage: (imageName) =>
    request(`/api/images/${encodeURIComponent(imageName)}`, {
      method: 'DELETE',
    }),
  getQualityGate: () => request('/api/settings/quality-gate'),
  updateQualityGate: (policy) =>
    request('/api/settings/quality-gate', {
      method: 'PUT',
      body: JSON.stringify(policy),
    }),
};

export function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
}

export function formatDuration(ms) {
  if (!ms || ms <= 0) return '—';
  if (ms < 1000) return `${ms}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return `${m}m ${s}s`;
}

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.floor((Date.now() - ts) / 1000);
  if (diffSec < 15) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return new Date(ts).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export function formatDateHeading(yyyyMmDd) {
  if (!yyyyMmDd) return 'Unknown Date';
  const [y, m, d] = yyyyMmDd.split('-').map(Number);
  const dateObj = new Date(Date.UTC(y, m - 1, d));
  const todayUtc = new Date().toISOString().slice(0, 10);
  const yesterdayUtc = new Date(Date.now() - 86400000)
    .toISOString()
    .slice(0, 10);

  const formatted = dateObj.toLocaleDateString(undefined, {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });

  if (yyyyMmDd === todayUtc) return `Today · ${formatted}`;
  if (yyyyMmDd === yesterdayUtc) return `Yesterday · ${formatted}`;
  return formatted;
}

export function formatTimeShort(iso) {
  if (!iso) return '';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return '';
  return new Date(ts).toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function shortDigest(digest) {
  if (!digest) return '—';
  const atIdx = digest.indexOf('@');
  const raw = atIdx > -1 ? digest.slice(atIdx + 1) : digest;
  if (raw.length <= 22) return raw;
  return `${raw.slice(0, 19)}…`;
}

export function splitImageName(fullName = '') {
  if (fullName.startsWith('workspace:')) {
    return { repo: 'Workspace', tag: fullName.replace(/^workspace:/, '') };
  }
  const lastColon = fullName.lastIndexOf(':');
  const lastSlash = fullName.lastIndexOf('/');
  if (lastColon > lastSlash) {
    return {
      repo: fullName.slice(0, lastColon),
      tag: fullName.slice(lastColon + 1),
    };
  }
  return { repo: fullName, tag: 'latest' };
}
