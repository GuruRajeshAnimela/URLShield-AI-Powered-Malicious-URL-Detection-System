import React from 'react';
import { Cpu } from 'lucide-react';
import { formatPercent, getCategoryMeta } from '../utils/formatters';

export default function ModelInfo({ modelInfo, loading, error }) {
  const categories = modelInfo?.categories || [];

  return (
    <section className="surface-card model-card" aria-label="Model Information">
      <div className="section-head">
        <div>
          <h2 className="section-title">Model Information</h2>
          <p className="section-subtitle">
            Metrics reported directly from the held-out stratified test evaluation.
          </p>
        </div>
        <span className="model-icon-badge">
          <Cpu size={16} />
        </span>
      </div>

      {loading ? (
        <p className="muted-note">Loading model evaluation metrics...</p>
      ) : error ? (
        <p className="muted-note error-text">{error}</p>
      ) : !modelInfo || modelInfo.status !== 'ready' ? (
        <p className="muted-note">
          Model artifacts are not loaded. Run the training pipeline first.
        </p>
      ) : (
        <>
          <div className="model-meta-row">
            <div className="model-meta-item">
              <span className="meta-label">Selected Algorithm</span>
              <span className="meta-value">{modelInfo.model_name}</span>
            </div>
            <div className="model-meta-item">
              <span className="meta-label">Accuracy</span>
              <span className="meta-value">{formatPercent(modelInfo.accuracy)}</span>
            </div>
            <div className="model-meta-item">
              <span className="meta-label">Precision (Weighted)</span>
              <span className="meta-value">{formatPercent(modelInfo.precision)}</span>
            </div>
            <div className="model-meta-item">
              <span className="meta-label">Recall (Weighted)</span>
              <span className="meta-value">{formatPercent(modelInfo.recall)}</span>
            </div>
            <div className="model-meta-item">
              <span className="meta-label">F1-Score (Weighted)</span>
              <span className="meta-value">{formatPercent(modelInfo.f1_score)}</span>
            </div>
            <div className="model-meta-item">
              <span className="meta-label">Phishing / Malware Recall</span>
              <span className="meta-value">
                {formatPercent(modelInfo.phishing_recall)} / {formatPercent(modelInfo.malware_recall)}
              </span>
            </div>
          </div>

          <div className="categories-row">
            <span className="meta-label">Supported Categories</span>
            <div className="categories-list">
              {categories.map((cat) => {
                const meta = getCategoryMeta(cat);
                return (
                  <span key={cat} className={`category-badge badge-sm ${meta.className}`}>
                    {meta.label}
                  </span>
                );
              })}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
