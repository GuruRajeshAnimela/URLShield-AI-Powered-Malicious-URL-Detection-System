import React from 'react';
import { ScanLine, ShieldCheck, ShieldAlert } from 'lucide-react';

export default function SummaryCards({ summary }) {
  const total = summary?.total_scans ?? 0;
  const benign = summary?.benign_count ?? 0;
  const threats = summary?.threats_count ?? 0;

  const stats = [
    {
      label: 'Total URLs Scanned',
      value: total,
      icon: ScanLine,
      tone: 'tone-accent',
    },
    {
      label: 'Benign URLs Detected',
      value: benign,
      icon: ShieldCheck,
      tone: 'tone-benign',
    },
    {
      label: 'Threats Detected',
      value: threats,
      icon: ShieldAlert,
      tone: 'tone-threat',
    },
  ];

  return (
    <section className="summary-grid" aria-label="Scan Summary">
      {stats.map((item) => {
        const Icon = item.icon;
        return (
          <div key={item.label} className="surface-card stat-card">
            <div className="stat-header">
              <span className="stat-label">{item.label}</span>
              <span className={`stat-icon ${item.tone}`}>
                <Icon size={16} strokeWidth={1.9} />
              </span>
            </div>
            <div className="stat-value">{item.value.toLocaleString()}</div>
          </div>
        );
      })}
    </section>
  );
}
