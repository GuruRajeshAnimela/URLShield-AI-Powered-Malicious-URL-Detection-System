import React from 'react';
import {
  LayoutDashboard,
  SearchCheck,
  History,
  Settings,
  Shield,
  Menu,
  X,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'scanner', label: 'URL Scanner', icon: SearchCheck },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({
  activeTab,
  onSelectTab,
  apiHealthy,
  mobileOpen,
  onToggleMobile,
}) {
  return (
    <>
      <div className="mobile-topbar">
        <div className="brand-inline">
          <span className="brand-icon">
            <Shield size={18} strokeWidth={2} />
          </span>
          <span className="brand-name">URLShield</span>
        </div>
        <button
          type="button"
          className="icon-btn"
          onClick={onToggleMobile}
          aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
        >
          {mobileOpen ? <X size={20} /> : <Menu size={20} />}
        </button>
      </div>

      {mobileOpen && (
        <div className="sidebar-backdrop" onClick={onToggleMobile} />
      )}

      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
        <div className="sidebar-header">
          <div className="brand-icon">
            <Shield size={20} strokeWidth={2} />
          </div>
          <div>
            <div className="brand-name">URLShield</div>
            <div className="brand-sub">ML Threat Detection</div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? 'nav-item-active' : ''}`}
                onClick={() => {
                  onSelectTab(item.id);
                  if (mobileOpen) onToggleMobile();
                }}
              >
                <Icon size={17} strokeWidth={1.9} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="status-pill">
            <span
              className={`status-dot ${
                apiHealthy === true
                  ? 'status-dot-ok'
                  : apiHealthy === false
                  ? 'status-dot-err'
                  : 'status-dot-idle'
              }`}
            />
            <span className="status-text">
              {apiHealthy === true
                ? 'API Connected'
                : apiHealthy === false
                ? 'API Offline'
                : 'Checking API...'}
            </span>
          </div>
        </div>
      </aside>
    </>
  );
}
