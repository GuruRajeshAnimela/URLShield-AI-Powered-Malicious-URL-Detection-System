import React, { useCallback, useEffect, useState } from 'react';
import Sidebar from './components/Sidebar';
import SummaryCards from './components/SummaryCards';
import UrlScanner from './components/UrlScanner';
import ScanResult from './components/ScanResult';
import RecentScans from './components/RecentScans';
import ModelInfo from './components/ModelInfo';
import SettingsView from './components/SettingsView';
import {
  checkHealth,
  clearScanHistory,
  fetchModelInfo,
  fetchScanHistory,
  predictUrl,
} from './api/urlshieldApi';
import { validateUrlInput } from './utils/formatters';

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [apiHealthy, setApiHealthy] = useState(null);
  const [modelInfo, setModelInfo] = useState(null);
  const [modelLoading, setModelLoading] = useState(true);
  const [modelError, setModelError] = useState(null);

  const [urlInput, setUrlInput] = useState('');
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState(null);
  const [latestResult, setLatestResult] = useState(null);

  const [scans, setScans] = useState([]);
  const [summary, setSummary] = useState({
    total_scans: 0,
    benign_count: 0,
    threats_count: 0,
  });
  const [clearingHistory, setClearingHistory] = useState(false);

  const loadBackendState = useCallback(async () => {
    setModelLoading(true);
    setModelError(null);
    try {
      const health = await checkHealth();
      setApiHealthy(health?.status === 'healthy');

      const [infoRes, historyRes] = await Promise.all([
        fetchModelInfo().catch((err) => {
          setModelError(err.message);
          return null;
        }),
        fetchScanHistory(100).catch(() => null),
      ]);

      if (infoRes) {
        setModelInfo(infoRes);
      }
      if (historyRes) {
        setScans(historyRes.scans || []);
        if (historyRes.summary) {
          setSummary(historyRes.summary);
        }
      }
      setModelLoading(false);
      return true;
    } catch {
      setApiHealthy(false);
      setModelError('Unable to connect to the URLShield Flask API.');
      setModelLoading(false);
      return false;
    }
  }, []);

  useEffect(() => {
    loadBackendState();
  }, [loadBackendState]);

  const handleScan = async () => {
    setScanError(null);
    const validationErr = validateUrlInput(urlInput);
    if (validationErr) {
      setScanError(validationErr);
      return;
    }

    setScanLoading(true);
    try {
      const data = await predictUrl(urlInput.trim());
      setLatestResult(data);
      const historyRes = await fetchScanHistory(100);
      setScans(historyRes.scans || []);
      if (historyRes.summary) {
        setSummary(historyRes.summary);
      }
      setApiHealthy(true);
    } catch (err) {
      setScanError(err.message || 'Failed to analyze URL.');
    } finally {
      setScanLoading(false);
    }
  };

  const handleClearInput = () => {
    setUrlInput('');
    setScanError(null);
    setLatestResult(null);
  };

  const handleClearHistory = async () => {
    setClearingHistory(true);
    try {
      await clearScanHistory();
      setScans([]);
      setSummary({ total_scans: 0, benign_count: 0, threats_count: 0 });
    } catch (err) {
      setScanError(err.message || 'Failed to clear scan history.');
    } finally {
      setClearingHistory(false);
    }
  };

  return (
    <div className="app-shell">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        apiHealthy={apiHealthy}
        mobileOpen={mobileOpen}
        onToggleMobile={() => setMobileOpen((prev) => !prev)}
      />

      <main className="main-content">
        <header className="page-header">
          <div className="header-brand-row">
            <h1 className="page-title">URLShield</h1>
            <span className="tagline-pill">Detect. Analyze. Protect.</span>
          </div>
          <p className="page-description">
            Analyze suspicious URLs using machine learning and identify potential online threats.
          </p>
        </header>

        {activeTab === 'overview' && (
          <div className="view-stack">
            <SummaryCards summary={summary} />

            <UrlScanner
              urlInput={urlInput}
              onChangeUrl={setUrlInput}
              onScan={handleScan}
              onClear={handleClearInput}
              loading={scanLoading}
              error={scanError}
            />

            <ScanResult result={latestResult} />

            <RecentScans
              scans={scans}
              onClearHistory={handleClearHistory}
              clearing={clearingHistory}
              compact
              onViewAll={() => setActiveTab('history')}
            />

            <ModelInfo
              modelInfo={modelInfo}
              loading={modelLoading}
              error={modelError}
            />
          </div>
        )}

        {activeTab === 'scanner' && (
          <div className="view-stack">
            <UrlScanner
              urlInput={urlInput}
              onChangeUrl={setUrlInput}
              onScan={handleScan}
              onClear={handleClearInput}
              loading={scanLoading}
              error={scanError}
            />
            <ScanResult result={latestResult} />
          </div>
        )}

        {activeTab === 'history' && (
          <div className="view-stack">
            <SummaryCards summary={summary} />
            <RecentScans
              scans={scans}
              onClearHistory={handleClearHistory}
              clearing={clearingHistory}
            />
          </div>
        )}

        {activeTab === 'settings' && (
          <div className="view-stack">
            <SettingsView
              modelInfo={modelInfo}
              onRefreshConnection={loadBackendState}
            />
          </div>
        )}
      </main>
    </div>
  );
}
