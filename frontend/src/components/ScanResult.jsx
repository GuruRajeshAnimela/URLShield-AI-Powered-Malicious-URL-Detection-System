import React from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  Bug,
  Info,
} from 'lucide-react';
import {
  FEATURE_LABELS,
  formatPercent,
  getCategoryMeta,
} from '../utils/formatters';

function getCategoryIcon(prediction) {
  switch ((prediction || '').toLowerCase()) {
    case 'benign':
      return ShieldCheck;
    case 'defacement':
      return AlertTriangle;
    case 'phishing':
      return ShieldAlert;
    case 'malware':
      return Bug;
    default:
      return Info;
  }
}

function formatFeatureValue(key, value) {
  if (typeof value === 'boolean') {
    return value ? 'Yes' : 'No';
  }
  return String(value);
}

export default function ScanResult({ result }) {
  if (!result) return null;

  const meta = getCategoryMeta(result.prediction);
  const Icon = getCategoryIcon(result.prediction);
  const featureEntries = Object.entries(result.features || {});
  const probEntries = result.probabilities
    ? Object.entries(result.probabilities).sort((a, b) => b[1] - a[1])
    : [];

  return (
    <section className="surface-card result-card" aria-label="Scan Result">
      <div className="result-top">
        <div className="result-title-group">
          <span className={`category-badge ${meta.className}`}>
            <Icon size={15} strokeWidth={2} />
            <span>{meta.label}</span>
          </span>
          <span className="risk-pill">
            Risk: <strong>{result.risk_level || 'Unknown'}</strong>
          </span>
        </div>

        {result.confidence !== null && result.confidence !== undefined && (
          <div className="confidence-block">
            <span className="confidence-label">Model Confidence</span>
            <span className="confidence-value">
              {formatPercent(result.confidence)}
            </span>
          </div>
        )}
      </div>

      <div className="result-url-box">
        <span className="result-url-label">Submitted URL</span>
        <code className="result-url-value">{result.url}</code>
      </div>

      <p className="result-summary-text">{meta.description}</p>

      {probEntries.length > 0 && (
        <div className="prob-section">
          <h3 className="subsection-title">Class Probabilities</h3>
          <div className="prob-list">
            {probEntries.map(([cls, prob]) => {
              const clsMeta = getCategoryMeta(cls);
              return (
                <div key={cls} className="prob-row">
                  <div className="prob-row-head">
                    <span className="prob-name">{clsMeta.label}</span>
                    <span className="prob-pct">{formatPercent(prob)}</span>
                  </div>
                  <div className="prob-track">
                    <div
                      className={`prob-fill ${clsMeta.className}`}
                      style={{ width: `${Math.max(2, Math.round(prob * 100))}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {featureEntries.length > 0 && (
        <div className="features-section">
          <h3 className="subsection-title">Selected Extracted URL Features</h3>
          <div className="features-grid">
            {featureEntries.map(([key, val]) => (
              <div key={key} className="feature-item">
                <span className="feature-key">
                  {FEATURE_LABELS[key] || key}
                </span>
                <span className="feature-val">
                  {formatFeatureValue(key, val)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="disclaimer-box">
        <Info size={15} className="disclaimer-icon" />
        <span>
          {result.disclaimer ||
            'Prediction is model-generated from URL lexical patterns and is not a guarantee of website safety.'}
        </span>
      </div>
    </section>
  );
}
