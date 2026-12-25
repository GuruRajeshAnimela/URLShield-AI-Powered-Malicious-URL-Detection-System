import React, { useState } from 'react';
import { Server, ShieldCheck, RefreshCw } from 'lucide-react';
import {
  getApiBaseUrl,
  resetApiBaseUrl,
  setApiBaseUrl,
} from '../api/urlshieldApi';
import { formatPercent } from '../utils/formatters';

export default function SettingsView({ modelInfo, onRefreshConnection }) {
  const [apiUrl, setApiUrl] = useState(() => getApiBaseUrl());
  const [statusMessage, setStatusMessage] = useState(null);
  const [testing, setTesting] = useState(false);

  const handleSave = async (event) => {
    event.preventDefault();
    const saved = setApiBaseUrl(apiUrl);
    setApiUrl(saved);
    setTesting(true);
    setStatusMessage(null);
    const ok = await onRefreshConnection();
    setTesting(false);
    setStatusMessage(
      ok
        ? { type: 'ok', text: `Connected to ${saved}` }
        : { type: 'err', text: `Could not reach backend at ${saved}` }
    );
  };

  const handleReset = async () => {
    const def = resetApiBaseUrl();
    setApiUrl(def);
    setTesting(true);
    setStatusMessage(null);
    const ok = await onRefreshConnection();
    setTesting(false);
    setStatusMessage(
      ok
        ? { type: 'ok', text: `Reset to ${def} and connected.` }
        : { type: 'err', text: `Reset to ${def}, but backend is currently unreachable.` }
    );
  };

  const comparison = modelInfo?.model_comparison
    ? Object.entries(modelInfo.model_comparison)
    : [];

  return (
    <div className="settings-stack">
      <section className="surface-card" aria-label="Backend Configuration">
        <div className="section-head">
          <div>
            <h2 className="section-title">API Configuration</h2>
            <p className="section-subtitle">
              Configure the Flask backend endpoint used for predictions and history.
            </p>
          </div>
          <span className="model-icon-badge">
            <Server size={16} />
          </span>
        </div>

        <form className="settings-form" onSubmit={handleSave}>
          <label className="field-label" htmlFor="api-base-url">
            Backend Base URL
          </label>
          <div className="settings-input-row">
            <input
              id="api-base-url"
              type="url"
              className="url-input settings-input"
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              placeholder="http://localhost:5000"
            />
            <button type="submit" className="btn btn-primary" disabled={testing}>
              <RefreshCw size={15} className={testing ? 'spin' : ''} />
              <span>{testing ? 'Testing...' : 'Save & Test'}</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleReset}
              disabled={testing}
            >
              Reset Default
            </button>
          </div>
          {statusMessage && (
            <p
              className={
                statusMessage.type === 'ok' ? 'status-msg-ok' : 'status-msg-err'
              }
            >
              {statusMessage.text}
            </p>
          )}
        </form>
      </section>

      {comparison.length > 0 && (
        <section className="surface-card" aria-label="Model Comparison">
          <div className="section-head">
            <div>
              <h2 className="section-title">Trained Model Comparison</h2>
              <p className="section-subtitle">
                Evaluation results across the three compared classifiers on the test split.
              </p>
            </div>
          </div>
          <div className="table-wrap">
            <table className="scans-table">
              <thead>
                <tr>
                  <th>Algorithm</th>
                  <th>Accuracy</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1-Score</th>
                  <th>Phishing Recall</th>
                  <th>Malware Recall</th>
                </tr>
              </thead>
              <tbody>
                {comparison.map(([name, m]) => (
                  <tr key={name}>
                    <td>
                      <strong>{name}</strong>
                      {name === modelInfo.model_name && (
                        <span className="selected-chip">Selected</span>
                      )}
                    </td>
                    <td className="cell-mono">{formatPercent(m.accuracy)}</td>
                    <td className="cell-mono">{formatPercent(m.precision)}</td>
                    <td className="cell-mono">{formatPercent(m.recall)}</td>
                    <td className="cell-mono">{formatPercent(m.f1_score)}</td>
                    <td className="cell-mono">{formatPercent(m.phishing_recall)}</td>
                    <td className="cell-mono">{formatPercent(m.malware_recall)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="surface-card" aria-label="Security Principles">
        <div className="section-head">
          <div>
            <h2 className="section-title">Analysis Safety Guarantees</h2>
            <p className="section-subtitle">
              How URLShield handles submitted URLs safely.
            </p>
          </div>
          <span className="model-icon-badge">
            <ShieldCheck size={16} />
          </span>
        </div>
        <ul className="safety-list">
          <li>Submitted URLs are never visited, fetched, or resolved over the network.</li>
          <li>No external scripts or remote page payloads are downloaded or executed.</li>
          <li>Classification relies solely on deterministic lexical and structural URL features.</li>
          <li>Presence of HTTPS indicates transport encryption only and never guarantees safety.</li>
        </ul>
      </section>
    </div>
  );
}
