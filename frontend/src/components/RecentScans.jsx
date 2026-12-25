import React, { useMemo, useState } from 'react';
import { Trash2, Clock, CheckCircle2, Search } from 'lucide-react';
import {
  formatPercent,
  formatTimestamp,
  getCategoryMeta,
} from '../utils/formatters';

export default function RecentScans({
  scans,
  onClearHistory,
  clearing,
  compact = false,
  onViewAll,
}) {
  const [filterCategory, setFilterCategory] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  const filteredScans = useMemo(() => {
    const list = Array.isArray(scans) ? scans : [];
    const subset = list.filter((scan) => {
      const matchesCat =
        filterCategory === 'all' ||
        (scan.prediction || '').toLowerCase() === filterCategory;
      const matchesQuery =
        !searchQuery.trim() ||
        (scan.url || '').toLowerCase().includes(searchQuery.trim().toLowerCase());
      return matchesCat && matchesQuery;
    });
    return compact ? subset.slice(0, 6) : subset;
  }, [scans, filterCategory, searchQuery, compact]);

  const hasScans = Array.isArray(scans) && scans.length > 0;

  return (
    <section className="surface-card history-card" aria-label="Recent Scans">
      <div className="section-head">
        <div>
          <h2 className="section-title">
            {compact ? 'Recent Scans' : 'Scan History'}
          </h2>
          <p className="section-subtitle">
            {compact
              ? 'Latest URL analyses persisted in local history.'
              : 'Complete log of analyzed URLs stored in SQLite.'}
          </p>
        </div>

        <div className="section-actions">
          {compact && hasScans && onViewAll && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onViewAll}
            >
              View All
            </button>
          )}
          {hasScans && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={onClearHistory}
              disabled={clearing}
            >
              <Trash2 size={14} />
              <span>{clearing ? 'Clearing...' : 'Clear History'}</span>
            </button>
          )}
        </div>
      </div>

      {!compact && hasScans && (
        <div className="history-filters">
          <div className="filter-search">
            <Search size={14} className="filter-search-icon" />
            <input
              type="text"
              className="filter-input"
              placeholder="Filter scanned URLs..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <div className="filter-pills">
            {['all', 'benign', 'defacement', 'phishing', 'malware'].map((cat) => (
              <button
                key={cat}
                type="button"
                className={`filter-pill ${
                  filterCategory === cat ? 'filter-pill-active' : ''
                }`}
                onClick={() => setFilterCategory(cat)}
              >
                {cat === 'all' ? 'All' : getCategoryMeta(cat).label}
              </button>
            ))}
          </div>
        </div>
      )}

      {!hasScans ? (
        <div className="empty-state">
          <Clock size={26} strokeWidth={1.6} className="empty-icon" />
          <p className="empty-title">No URL scans recorded yet</p>
          <p className="empty-subtitle">
            Submit a URL above to run real-time classification and build your scan history.
          </p>
        </div>
      ) : filteredScans.length === 0 ? (
        <div className="empty-state">
          <p className="empty-title">No matching scans found</p>
          <p className="empty-subtitle">
            Adjust your category filter or search term.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="scans-table">
            <thead>
              <tr>
                <th>URL</th>
                <th>Predicted Category</th>
                <th>Confidence</th>
                <th>Date &amp; Time</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredScans.map((scan) => {
                const meta = getCategoryMeta(scan.prediction);
                return (
                  <tr key={scan.id}>
                    <td className="cell-url" title={scan.url}>
                      <code>{scan.url}</code>
                    </td>
                    <td>
                      <span className={`category-badge badge-sm ${meta.className}`}>
                        {meta.label}
                      </span>
                    </td>
                    <td className="cell-mono">
                      {formatPercent(scan.confidence)}
                    </td>
                    <td className="cell-muted">
                      {formatTimestamp(scan.scanned_at)}
                    </td>
                    <td>
                      <span className="status-tag">
                        <CheckCircle2 size={13} />
                        <span>{scan.status || 'completed'}</span>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
