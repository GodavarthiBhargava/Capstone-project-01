import React from 'react';
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { StatItem, SummaryResponse } from '../types/vulnerability';

interface AnalyticsGridProps {
  priorityStats: StatItem[];
  scannerStats: StatItem[];
  summary: SummaryResponse | null;
}

const PRIORITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f59e0b',
  MEDIUM: '#3b82f6',
  LOW: '#10b981',
};

const SCANNER_COLORS: Record<string, string> = {
  trivy: '#06b6d4',
  'npm-audit': '#8b5cf6',
  semgrep: '#10b981',
  trufflehog: '#f43f5e',
};

// Custom tooltip renderer for dark mode SOC theme
const CustomTooltip = ({ active, payload, label }: any) => {
  if (active && payload && payload.length) {
    return (
      <div className="bg-slate-900 border border-slate-700 p-2.5 rounded-lg shadow-xl text-xs">
        <p className="font-bold text-white mb-1">{label || payload[0].name}</p>
        <p className="text-slate-300">
          Findings: <span className="font-mono font-bold text-cyber-cyan">{payload[0].value}</span>
        </p>
        {payload[0].payload?.percentage !== undefined && (
          <p className="text-slate-400">
            Share: <span className="font-mono">{payload[0].payload.percentage}%</span>
          </p>
        )}
      </div>
    );
  }
  return null;
};

export const AnalyticsGrid: React.FC<AnalyticsGridProps> = ({
  priorityStats,
  scannerStats,
  summary,
}) => {
  // Score range distribution data (derived from dataset: min 2.83, max 8.42)
  const scoreDistribution = [
    { range: '2.0 - 3.9 (Low)', count: 7, priority: 'LOW' },
    { range: '4.0 - 4.9 (Med)', count: 48, priority: 'MEDIUM' },
    { range: '5.0 - 5.9 (Med)', count: 119, priority: 'MEDIUM' },
    { range: '6.0 - 6.9 (High)', count: 68, priority: 'HIGH' },
    { range: '7.0 - 7.9 (High)', count: 25, priority: 'HIGH' },
    { range: '8.0 - 8.9 (Crit)', count: 12, priority: 'CRITICAL' },
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
      {/* 1. Priority Distribution (Donut Chart) */}
      <div className="p-4 rounded-xl bg-surface-card border border-surface-border flex flex-col justify-between">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center justify-between">
            <span>Priority Distribution</span>
            <span className="text-xs font-normal text-slate-400">279 Total</span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Operational triage classification
          </p>
        </div>

        <div className="h-56 my-2">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={priorityStats}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={80}
                paddingAngle={4}
                dataKey="value"
              >
                {priorityStats.map((entry) => (
                  <Cell
                    key={`cell-${entry.name}`}
                    fill={PRIORITY_COLORS[entry.name] || '#94a3b8'}
                    stroke="#0f172a"
                    strokeWidth={2}
                  />
                ))}
              </Pie>
              <Tooltip content={<CustomTooltip />} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Legend */}
        <div className="grid grid-cols-2 gap-2 text-xs pt-2 border-t border-surface-border/50">
          {priorityStats.map((stat) => (
            <div key={stat.name} className="flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: PRIORITY_COLORS[stat.name] || '#94a3b8' }}
                />
                <span className="text-slate-300 font-medium">{stat.name}</span>
              </div>
              <span className="font-mono text-slate-400">
                {stat.value} ({stat.percentage}%)
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* 2. AI Risk Score Distribution (Histogram) */}
      <div className="p-4 rounded-xl bg-surface-card border border-surface-border flex flex-col justify-between">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center justify-between">
            <span>AI Risk Score Spectrum</span>
            <span className="text-xs font-mono text-cyber-purple">Min: 2.83 | Max: 8.42</span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Findings count across AI score buckets
          </p>
        </div>

        <div className="h-56 my-2">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={scoreDistribution} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <XAxis dataKey="range" tick={{ fontSize: 10, fill: '#94a3b8' }} interval={0} angle={-15} textAnchor="end" height={35} />
              <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                {scoreDistribution.map((entry, index) => (
                  <Cell
                    key={`bar-${index}`}
                    fill={PRIORITY_COLORS[entry.priority] || '#3b82f6'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="flex items-center justify-between text-xs pt-2 border-t border-surface-border/50 text-slate-400">
          <span>Mean Score: <strong className="text-slate-200">{summary?.average_ai_risk_score || 5.62}</strong></span>
          <span>CVSS Baseline: <strong className="text-slate-200">{summary?.average_cvss || 6.72}</strong></span>
        </div>
      </div>

      {/* 3. Scanner Coverage Breakdown */}
      <div className="p-4 rounded-xl bg-surface-card border border-surface-border flex flex-col justify-between">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center justify-between">
            <span>Security Scanner Coverage</span>
            <span className="text-xs font-normal text-slate-400">Multi-Modal Scans</span>
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            SAST, SCA, Container & Secrets
          </p>
        </div>

        <div className="h-56 my-2">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              layout="vertical"
              data={scannerStats}
              margin={{ top: 10, right: 20, left: 10, bottom: 0 }}
            >
              <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} />
              <YAxis
                type="category"
                dataKey="name"
                tick={{ fontSize: 11, fill: '#e2e8f0', fontWeight: 500 }}
                width={75}
              />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                {scannerStats.map((entry) => (
                  <Cell
                    key={`scanner-${entry.name}`}
                    fill={SCANNER_COLORS[entry.name.toLowerCase()] || '#6366f1'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="grid grid-cols-2 gap-2 text-xs pt-2 border-t border-surface-border/50">
          {scannerStats.map((scanner) => (
            <div key={scanner.name} className="flex items-center justify-between">
              <span className="text-slate-300 capitalize">{scanner.name}</span>
              <span className="font-mono text-slate-400">
                {scanner.value} ({scanner.percentage}%)
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
