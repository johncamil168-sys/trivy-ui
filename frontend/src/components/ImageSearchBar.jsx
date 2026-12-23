import React, { useEffect, useRef, useState } from 'react';
import {
  Search,
  Box,
  Play,
  SlidersHorizontal,
  CornerDownLeft,
  X,
  ArrowUpRight,
} from 'lucide-react';
import { api, formatBytes, formatRelativeTime } from '../api.js';
import { GradeBadge, SeverityBar } from './SeverityBar.jsx';

export function ImageSearchBar({
  onScanImage,
  onOpenExistingScan,
  scanning = false,
}) {
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(false);
  const [showOptions, setShowOptions] = useState(false);
  const [suggestions, setSuggestions] = useState([]);
  const [loading, setLoading] = useState(false);
  const [dockerError, setDockerError] = useState('');
  const [highlighted, setHighlighted] = useState(0);

  const [ignoreUnfixed, setIgnoreUnfixed] = useState(false);
  const [skipDbUpdate, setSkipDbUpdate] = useState(false);

  const shellRef = useRef(null);
  const inputRef = useRef(null);
  const debounceRef = useRef(null);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
        setOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    const onPointerDown = (e) => {
      if (shellRef.current && !shellRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    return () => document.removeEventListener('mousedown', onPointerDown);
  }, []);

  const fetchSuggestions = async (q) => {
    setLoading(true);
    setDockerError('');
    try {
      const data = await api.searchDockerImages(q);
      setSuggestions(data.images || []);
      setHighlighted(0);
    } catch (err) {
      setDockerError(err.message);
      setSuggestions([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      fetchSuggestions(query);
    }, 100);
    return () => clearTimeout(debounceRef.current);
  }, [query, open]);

  const triggerScan = (imageName) => {
    const trimmed = String(imageName || '').trim();
    if (!trimmed) return;
    setOpen(false);
    setQuery('');
    onScanImage({
      imageName: trimmed,
      ignoreUnfixed,
      skipDbUpdate,
      includeSecrets: true,
    });
  };

  const openReport = (scanId) => {
    setOpen(false);
    setQuery('');
    onOpenExistingScan?.(scanId);
  };

  const hasExactMatch = suggestions.some(
    (s) => s.name.toLowerCase() === query.trim().toLowerCase()
  );
  const showCustomEntry = query.trim().length > 0 && !hasExactMatch;
  const totalSelectable = suggestions.length + (showCustomEntry ? 1 : 0);

  const handleKeyDown = (e) => {
    if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      setOpen(true);
      return;
    }
    if (e.key === 'Escape') {
      setOpen(false);
      inputRef.current?.blur();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (totalSelectable > 0) {
        setHighlighted((prev) => (prev + 1) % totalSelectable);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (totalSelectable > 0) {
        setHighlighted((prev) => (prev - 1 + totalSelectable) % totalSelectable);
      }
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (open && suggestions.length > 0 && highlighted < suggestions.length) {
        const chosen = suggestions[highlighted];
        if (chosen.lastScan && onOpenExistingScan && !e.shiftKey) {
          openReport(chosen.lastScan.id);
        } else {
          triggerScan(chosen.name);
        }
      } else if (query.trim()) {
        triggerScan(query.trim());
      }
    }
  };

  return (
    <div className="search-shell" ref={shellRef}>
      <form
        className="search-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (query.trim()) triggerScan(query.trim());
          else setOpen(true);
        }}
      >
        <Search size={16} className="search-icon" />
        <input
          id="image-search-input"
          ref={inputRef}
          type="text"
          className="search-input mono"
          value={query}
          placeholder="Search or enter local Docker image (e.g. nginx:alpine)..."
          autoComplete="off"
          spellCheck="false"
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setQuery(e.target.value);
            if (!open) setOpen(true);
          }}
          onKeyDown={handleKeyDown}
        />
        {query && (
          <button
            type="button"
            className="search-clear-btn"
            title="Clear"
            onClick={() => {
              setQuery('');
              inputRef.current?.focus();
            }}
          >
            <X size={14} />
          </button>
        )}
        {!open && !query && <span className="kbd-hint">⌘K</span>}
        <button
          type="button"
          className={`search-options-toggle ${showOptions ? 'active' : ''}`}
          title="Scan options"
          onClick={() => {
            setOpen(true);
            setShowOptions((v) => !v);
          }}
        >
          <SlidersHorizontal size={14} />
        </button>
        <button
          id="scan-submit-btn"
          type="submit"
          className="btn btn-primary btn-sm"
          disabled={scanning || (!query.trim() && !open)}
        >
          <Play size={12} />
          Scan
        </button>
      </form>

      {open && (
        <div
          className="search-popover"
          role="listbox"
          aria-label="Local Docker images"
        >
          <div className="popover-header">
            <span>
              Local Docker Images{' '}
              {!loading && (
                <span style={{ color: 'var(--ink-muted)', fontWeight: 500 }}>
                  ({suggestions.length})
                </span>
              )}
            </span>
            <span style={{ fontSize: 11, color: 'var(--ink-muted)', fontWeight: 500 }}>
              ↑↓ navigate · Enter select
            </span>
          </div>

          {showOptions && (
            <div className="popover-options-bar">
              <label className="option-check">
                <input
                  type="checkbox"
                  checked={ignoreUnfixed}
                  onChange={(e) => setIgnoreUnfixed(e.target.checked)}
                />
                Ignore unfixed CVEs
              </label>
              <label className="option-check">
                <input
                  type="checkbox"
                  checked={skipDbUpdate}
                  onChange={(e) => setSkipDbUpdate(e.target.checked)}
                />
                Skip DB update (offline)
              </label>
            </div>
          )}

          <div className="popover-list">
            {dockerError && (
              <div className="callout-banner callout-warn" style={{ margin: 6 }}>
                Unable to list local images: {dockerError}
              </div>
            )}

            {!loading && suggestions.length === 0 && !showCustomEntry && (
              <div className="empty-state" style={{ padding: '22px 16px' }}>
                <Box size={22} />
                <div style={{ fontSize: 13 }}>
                  No local Docker images found. Type any image name and press Enter to scan.
                </div>
              </div>
            )}

            {suggestions.map((img, idx) => {
              const hasScan = Boolean(img.lastScan);
              return (
                <div
                  key={`${img.name}-${img.shortId}`}
                  role="option"
                  aria-selected={highlighted === idx}
                  className={`suggestion-row ${highlighted === idx ? 'highlighted' : ''}`}
                  onMouseEnter={() => setHighlighted(idx)}
                  onClick={() => {
                    if (hasScan && onOpenExistingScan) {
                      openReport(img.lastScan.id);
                    } else {
                      triggerScan(img.name);
                    }
                  }}
                >
                  <div className="suggestion-left">
                    <div className="suggestion-icon">
                      <Box size={15} />
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div className="suggestion-name">
                        <span className="mono">{img.repository}</span>
                        <span className="tag-chip">{img.tag}</span>
                      </div>
                      <div className="suggestion-sub">
                        <span className="mono">{img.shortId}</span>
                        <span>{formatBytes(img.size)}</span>
                        {hasScan && (
                          <span>
                            Scanned {formatRelativeTime(img.lastScan.scannedAt)}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="suggestion-right">
                    {hasScan ? (
                      <>
                        <SeverityBar
                          counts={img.lastScan.counts}
                          size="sm"
                          showUnknown={false}
                        />
                        <GradeBadge grade={img.lastScan.grade} size="sm" />
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          style={{ padding: '4px 8px', fontSize: 11.5 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            openReport(img.lastScan.id);
                          }}
                        >
                          Open <ArrowUpRight size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          style={{ padding: '4px 7px', fontSize: 11.5 }}
                          title="Run fresh scan"
                          onClick={(e) => {
                            e.stopPropagation();
                            triggerScan(img.name);
                          }}
                        >
                          <Play size={12} />
                        </button>
                      </>
                    ) : (
                      <span
                        style={{
                          fontSize: 12,
                          color: 'var(--accent)',
                          fontWeight: 600,
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 4,
                        }}
                      >
                        Scan <CornerDownLeft size={12} />
                      </span>
                    )}
                  </div>
                </div>
              );
            })}

            {showCustomEntry && (
              <div
                role="option"
                aria-selected={highlighted === suggestions.length}
                className={`suggestion-row ${highlighted === suggestions.length ? 'highlighted' : ''}`}
                onMouseEnter={() => setHighlighted(suggestions.length)}
                onClick={() => triggerScan(query.trim())}
              >
                <div className="suggestion-left">
                  <div className="suggestion-icon">
                    <Play size={14} />
                  </div>
                  <div>
                    <div className="suggestion-name">
                      Scan <span className="mono">&ldquo;{query.trim()}&rdquo;</span>
                    </div>
                    <div className="suggestion-sub">
                      Press Enter to run Trivy on this image
                    </div>
                  </div>
                </div>
                <span className="kbd-hint">Enter</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
