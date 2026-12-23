import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Calendar,
  LayoutGrid,
  Loader2,
  Menu,
  Shield,
  X,
} from 'lucide-react';
import { api } from './api.js';
import { CompareModal } from './components/CompareModal.jsx';
import { HistoryPage } from './components/HistoryPage.jsx';
import { ImageSearchBar } from './components/ImageSearchBar.jsx';
import { OverviewPage } from './components/OverviewPage.jsx';
import { ReportDetailPage } from './components/ReportDetailPage.jsx';
import { GradeBadge } from './components/SeverityBar.jsx';

export function App() {
  const [view, setView] = useState('overview'); // 'overview' | 'history' | 'report'
  const [reportSubTab, setReportSubTab] = useState('vulns'); // 'vulns' | 'upgrades' | 'history'
  const [historyImageFilter, setHistoryImageFilter] = useState('');

  const [systemStatus, setSystemStatus] = useState(null);
  const [images, setImages] = useState([]);
  const [localImages, setLocalImages] = useState([]);
  const [historyDays, setHistoryDays] = useState([]);
  const [activeScanDetail, setActiveScanDetail] = useState(null);
  const [loadingReport, setLoadingReport] = useState(false);

  const [jobs, setJobs] = useState([]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [compareData, setCompareData] = useState(null);
  const [toasts, setToasts] = useState([]);

  const completedJobIdsRef = useRef(new Set());

  const addToast = useCallback((message, tone = 'info') => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  const refreshCore = useCallback(async () => {
    try {
      const [statusRes, imagesRes, historyRes] = await Promise.all([
        api.getSystemStatus(),
        api.listImages(),
        api.getHistory(historyImageFilter),
      ]);
      setSystemStatus(statusRes);
      setImages(imagesRes.images || []);
      setHistoryDays(historyRes.days || []);
    } catch (err) {
      console.error('Failed to refresh data:', err);
    }
  }, [historyImageFilter]);

  const refreshLocalImages = useCallback(async () => {
    try {
      const res = await api.searchDockerImages('');
      setLocalImages(res.images || []);
    } catch {
      // keep previous list on transient failure
    }
  }, []);

  const openScan = useCallback(
    async (scanId, subTab = 'vulns') => {
      setLoadingReport(true);
      setMobileNavOpen(false);
      try {
        const data = await api.getScanDetail(scanId);
        setActiveScanDetail(data);
        setView('report');
        if (subTab) setReportSubTab(subTab);
      } catch (err) {
        addToast(err.message, 'error');
      } finally {
        setLoadingReport(false);
      }
    },
    [addToast]
  );

  useEffect(() => {
    refreshCore();
    refreshLocalImages();
  }, [refreshCore, refreshLocalImages]);

  const activeJobs = jobs.filter(
    (j) => j.status === 'running' || j.status === 'queued'
  );
  const hasRunningJobs = activeJobs.length > 0;

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const { jobs: list } = await api.listJobs();
        if (!active) return;
        setJobs(list || []);

        const remainingActive = (list || []).filter(
          (j) => j.status === 'running' || j.status === 'queued'
        );

        for (const j of list || []) {
          if (
            (j.status === 'completed' || j.status === 'failed') &&
            !completedJobIdsRef.current.has(j.id)
          ) {
            completedJobIdsRef.current.add(j.id);
            if (j.status === 'completed') {
              await refreshCore();
              await refreshLocalImages();
              if (j.scanId) {
                addToast(`Scan finished for ${j.target}`, 'success');
                if (remainingActive.length === 0) {
                  openScan(j.scanId, 'vulns');
                }
              }
            } else if (j.status === 'failed') {
              addToast(`Scan failed (${j.target}): ${j.error}`, 'error');
            }
          }
        }
      } catch {
        // ignore transient poll error
      }
    };

    poll();
    const interval = setInterval(poll, hasRunningJobs ? 1200 : 8000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [hasRunningJobs, addToast, openScan, refreshCore, refreshLocalImages]);

  const handleStartImageScan = async ({
    imageName,
    ignoreUnfixed = false,
    skipDbUpdate = false,
    includeSecrets = true,
  }) => {
    try {
      const { job } = await api.startScan({
        targetType: 'image',
        imageName,
        ignoreUnfixed,
        skipDbUpdate,
        includeSecrets,
      });
      setJobs((prev) => [job, ...prev.filter((p) => p.id !== job.id)]);
      addToast(`Scanning ${imageName}...`, 'info');
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const handleBatchScan = async (imageNames = []) => {
    if (!imageNames.length) return;
    const newJobs = [];
    for (const name of imageNames) {
      try {
        const { job } = await api.startScan({
          targetType: 'image',
          imageName: name,
          includeSecrets: true,
        });
        newJobs.push(job);
      } catch {
        // continue queueing others
      }
    }
    if (newJobs.length > 0) {
      setJobs((prev) => [...newJobs, ...prev]);
      addToast(
        `Queued ${newJobs.length} image${newJobs.length === 1 ? '' : 's'} for scan`,
        'info'
      );
    }
  };

  const handleRescan = (imageName, artifactType) => {
    if (artifactType === 'filesystem' || imageName.startsWith('workspace:')) {
      api
        .startScan({ targetType: 'workspace' })
        .then(({ job }) => {
          setJobs((prev) => [job, ...prev]);
          addToast('Scanning /workspace...', 'info');
        })
        .catch((err) => addToast(err.message, 'error'));
    } else {
      handleStartImageScan({ imageName });
    }
  };

  const handleCompare = async (id, otherId) => {
    try {
      const data = await api.compareScans(id, otherId);
      setCompareData(data);
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const handleDeleteScan = async (scanId) => {
    try {
      await api.deleteScan(scanId);
      addToast('Scan deleted', 'info');
      if (activeScanDetail?.scan?.id === scanId) {
        setActiveScanDetail(null);
        setView('overview');
      }
      await refreshCore();
      await refreshLocalImages();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const handleDeleteImage = async (imageName) => {
    try {
      await api.deleteImage(imageName);
      addToast(`Removed ${imageName}`, 'info');
      if (activeScanDetail?.scan?.imageName === imageName) {
        setActiveScanDetail(null);
        setView('overview');
      }
      await refreshCore();
      await refreshLocalImages();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const runningJob =
    activeJobs.find((j) => j.status === 'running') || activeJobs[0] || null;

  return (
    <div className="app-shell">
      {mobileNavOpen && (
        <div
          className="mobile-nav-backdrop"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Clean, Minimal Sidebar */}
      <aside
        className={`sidebar ${mobileNavOpen ? 'mobile-open' : ''}`}
        aria-label="Primary navigation"
      >
        <div className="sidebar-brand">
          <div className="brand-mark">
            <Shield size={18} />
          </div>
          <div style={{ flex: 1 }}>
            <div className="brand-title">Trivy Guard</div>
            <div className="brand-sub">
              <span>Scanner UI</span>
              {systemStatus?.trivy?.version && (
                <span className="brand-badge">v{systemStatus.trivy.version}</span>
              )}
            </div>
          </div>
          {mobileNavOpen && (
            <button
              type="button"
              className="rail-mini-btn"
              style={{ padding: 5 }}
              onClick={() => setMobileNavOpen(false)}
              aria-label="Close menu"
            >
              <X size={15} />
            </button>
          )}
        </div>

        <nav className="sidebar-nav">
          <div className="nav-list">
            <button
              type="button"
              className={`nav-item ${view === 'overview' ? 'active' : ''}`}
              onClick={() => {
                setView('overview');
                setMobileNavOpen(false);
              }}
            >
              <LayoutGrid size={16} />
              <span>Images</span>
              <span className="nav-pill">{images.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${view === 'history' ? 'active' : ''}`}
              onClick={() => {
                setHistoryImageFilter('');
                setView('history');
                setMobileNavOpen(false);
              }}
            >
              <Calendar size={16} />
              <span>History</span>
              <span className="nav-pill">{historyDays.length}d</span>
            </button>
          </div>

          {images.length > 0 && (
            <div>
              <div className="nav-section-title">Scanned Images</div>
              <div className="nav-list">
                {images.slice(0, 14).map((img) => {
                  const isActive =
                    view === 'report' &&
                    activeScanDetail?.scan?.imageName === img.imageName;
                  return (
                    <button
                      key={img.imageName}
                      type="button"
                      className={`nav-item ${isActive ? 'active' : ''}`}
                      style={{ justifyContent: 'space-between', padding: '7px 10px' }}
                      onClick={() => openScan(img.latest.id, 'vulns')}
                      title={img.imageName}
                    >
                      <span
                        className="mono"
                        style={{
                          fontSize: 12.5,
                          whiteSpace: 'nowrap',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          minWidth: 0,
                        }}
                      >
                        {img.imageName}
                      </span>
                      <GradeBadge grade={img.latest.grade} size="sm" />
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </nav>

        {/* Quiet Status Footer */}
        <div className="sidebar-footer">
          <div className="status-row">
            <span className="status-dot-wrap">
              <span
                className={`status-dot ${
                  systemStatus?.docker?.connected === false ? 'offline' : ''
                }`}
              />
              {systemStatus?.docker?.connected === false
                ? 'Docker Offline'
                : 'Docker Ready'}
            </span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--rail-muted)' }}>
              {systemStatus?.docker?.localImagesCount ?? localImages.length} local
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="main-area">
        <header className="topbar">
          <button
            type="button"
            className="btn btn-secondary btn-sm mobile-menu-btn"
            aria-label="Open menu"
            onClick={() => setMobileNavOpen(true)}
          >
            <Menu size={16} />
          </button>

          <div className="topbar-search-wrap">
            <ImageSearchBar
              onScanImage={handleStartImageScan}
              onOpenExistingScan={(id) => openScan(id, 'vulns')}
              scanning={false}
            />
          </div>
        </header>

        <main className="page-content">
          {runningJob && (
            <div className="job-banner" role="status" aria-live="polite">
              <div className="job-banner-left">
                <Loader2 size={18} className="spinner" color="#2dd4bf" />
                <div>
                  <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                    Scanning <span className="mono">{runningJob.target}</span>
                    {activeJobs.length > 1 && (
                      <span style={{ color: '#94a3b8', fontWeight: 500 }}>
                        {' '}
                        (+{activeJobs.length - 1} queued)
                      </span>
                    )}
                  </div>
                  <div className="job-phase">{runningJob.phase}</div>
                </div>
              </div>
            </div>
          )}

          {loadingReport ? (
            <div className="card">
              <div className="empty-state">
                <Loader2 size={24} className="spinner" color="var(--accent)" />
                <div>Loading report...</div>
              </div>
            </div>
          ) : view === 'overview' ? (
            <OverviewPage
              images={images}
              localImages={localImages}
              onOpenScan={(id) => openScan(id, 'vulns')}
              onRescanImage={handleRescan}
              onBatchScan={handleBatchScan}
              onDeleteImage={handleDeleteImage}
            />
          ) : view === 'history' ? (
            <HistoryPage
              days={historyDays}
              images={images}
              selectedImageFilter={historyImageFilter}
              onChangeImageFilter={setHistoryImageFilter}
              onOpenScan={(id) => openScan(id, 'vulns')}
              onCompareScans={handleCompare}
              onRescanImage={handleRescan}
              onDeleteScan={handleDeleteScan}
            />
          ) : activeScanDetail ? (
            <ReportDetailPage
              detail={activeScanDetail}
              activeSubTab={reportSubTab}
              onChangeSubTab={setReportSubTab}
              onBackOverview={() => setView('overview')}
              onOpenScan={(id) => openScan(id, reportSubTab)}
              onRescan={handleRescan}
              onCompareScans={handleCompare}
              onToast={addToast}
            />
          ) : null}
        </main>
      </div>

      {compareData && (
        <CompareModal data={compareData} onClose={() => setCompareData(null)} />
      )}

      <div className="toast-stack" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            {t.message}
          </div>
        ))}
      </div>
    </div>
  );
}
export default App;
