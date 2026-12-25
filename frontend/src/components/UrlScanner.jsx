import React from 'react';
import { Search, Loader2, X, AlertCircle } from 'lucide-react';

export default function UrlScanner({
  urlInput,
  onChangeUrl,
  onScan,
  onClear,
  loading,
  error,
}) {
  const handleSubmit = (event) => {
    event.preventDefault();
    onScan();
  };

  return (
    <section className="surface-card scanner-card" aria-label="URL Scanner">
      <div className="section-head">
        <div>
          <h2 className="section-title">URL Scanner</h2>
          <p className="section-subtitle">
            Inspects lexical and structural URL patterns locally without visiting the target page.
          </p>
        </div>
      </div>

      <form className="scanner-form" onSubmit={handleSubmit} noValidate>
        <div className="input-wrapper">
          <Search size={17} className="input-icon" />
          <input
            type="text"
            className="url-input"
            value={urlInput}
            onChange={(e) => onChangeUrl(e.target.value)}
            placeholder="Enter a URL to analyze..."
            aria-label="URL to analyze"
            disabled={loading}
            autoComplete="off"
            spellCheck="false"
          />
          {urlInput && !loading && (
            <button
              type="button"
              className="input-clear-inline"
              onClick={onClear}
              aria-label="Clear URL input"
            >
              <X size={15} />
            </button>
          )}
        </div>

        <div className="scanner-actions">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={loading}
          >
            {loading ? (
              <>
                <Loader2 size={16} className="spin" />
                <span>Scanning...</span>
              </>
            ) : (
              <span>Scan URL</span>
            )}
          </button>

          <button
            type="button"
            className="btn btn-secondary"
            onClick={onClear}
            disabled={loading && !urlInput}
          >
            Clear
          </button>
        </div>
      </form>

      {error && (
        <div className="alert-error" role="alert">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}
    </section>
  );
}
