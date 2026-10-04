import React from 'react';
import { Shield, AlertTriangle, AlertOctagon, Info, Flame, TrendingUp } from 'lucide-react';
import { SummaryResponse } from '../types/vulnerability';

interface SummaryCardsProps {
  summary: SummaryResponse | null;
  onFilterPriority?: (priority: string) => void;
  selectedPriority?: string;
}

export const SummaryCards: React.FC<SummaryCardsProps> = ({
  summary,
  onFilterPriority,
  selectedPriority,
}) => {
  if (!summary) {
    return (
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {[...Array(5)].map((_, i) => (
          <div key={i} className="h-28 rounded-xl bg-surface-card animate-pulse border border-surface-border" />
        ))}
      </div>
    );
  }

  const cards = [
    {
      id: 'TOTAL',
      label: 'Total Findings',
      value: summary.total,
      subtext: `Avg AI Risk: ${summary.average_ai_risk_score} / 10`,
      icon: Shield,
      color: 'text-slate-200',
      bgGlow: 'hover:border-slate-500',
      badgeBg: 'bg-slate-800 text-slate-300',
      accent: 'border-l-4 border-l-slate-400',
    },
    {
      id: 'CRITICAL',
      label: 'Critical Priority',
      value: summary.critical,
      subtext: `${summary.critical_percentage}% of total findings`,
      icon: Flame,
      color: 'text-red-400',
      bgGlow: 'hover:border-red-500/60 glow-critical',
      badgeBg: 'bg-red-950/80 text-red-400 border border-red-800/50',
      accent: 'border-l-4 border-l-red-500',
    },
    {
      id: 'HIGH',
      label: 'High Priority',
      value: summary.high,
      subtext: `${summary.high_percentage}% of total findings`,
      icon: AlertOctagon,
      color: 'text-amber-400',
      bgGlow: 'hover:border-amber-500/60 glow-high',
      badgeBg: 'bg-amber-950/80 text-amber-400 border border-amber-800/50',
      accent: 'border-l-4 border-l-amber-500',
    },
    {
      id: 'MEDIUM',
      label: 'Medium Priority',
      value: summary.medium,
      subtext: `${((summary.medium / (summary.total || 1)) * 100).toFixed(1)}% of total findings`,
      icon: AlertTriangle,
      color: 'text-blue-400',
      bgGlow: 'hover:border-blue-500/60 glow-medium',
      badgeBg: 'bg-blue-950/80 text-blue-400 border border-blue-800/50',
      accent: 'border-l-4 border-l-blue-500',
    },
    {
      id: 'LOW',
      label: 'Low Priority',
      value: summary.low,
      subtext: `${((summary.low / (summary.total || 1)) * 100).toFixed(1)}% of total findings`,
      icon: Info,
      color: 'text-emerald-400',
      bgGlow: 'hover:border-emerald-500/60 glow-low',
      badgeBg: 'bg-emerald-950/80 text-emerald-400 border border-emerald-800/50',
      accent: 'border-l-4 border-l-emerald-500',
    },
  ];

  return (
    <div className="space-y-4">
      {/* 5 Main Metric Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        {cards.map((card) => {
          const Icon = card.icon;
          const isSelected = selectedPriority === card.id || (card.id === 'TOTAL' && selectedPriority === 'ALL');

          return (
            <div
              key={card.id}
              onClick={() => onFilterPriority && onFilterPriority(card.id === 'TOTAL' ? 'ALL' : card.id)}
              className={`p-4 rounded-xl bg-surface-card border transition-all duration-200 cursor-pointer ${
                card.accent
              } ${
                isSelected
                  ? 'border-white/50 ring-2 ring-cyber-blue/40 shadow-xl'
                  : 'border-surface-border ' + card.bgGlow
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {card.label}
                </span>
                <div className={`p-1.5 rounded-lg ${card.badgeBg}`}>
                  <Icon className="w-4 h-4" />
                </div>
              </div>
              <div className="flex items-baseline gap-2">
                <span className={`text-2xl sm:text-3xl font-bold font-mono ${card.color}`}>
                  {card.value}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1 truncate">
                {card.subtext}
              </p>
            </div>
          );
        })}
      </div>

      {/* Auxiliary Context Metrics Bar */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs bg-surface-card/60 border border-surface-border rounded-xl p-3">
        <div className="flex items-center justify-between px-3 py-1 border-r border-surface-border/50">
          <span className="text-slate-400 flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-cyber-cyan" /> Average AI Risk Score:
          </span>
          <span className="font-mono font-bold text-cyber-cyan text-sm">
            {summary.average_ai_risk_score} / 10.0
          </span>
        </div>
        <div className="flex items-center justify-between px-3 py-1 border-r border-surface-border/50">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-cyber-blue" /> Average Baseline CVSS:
          </span>
          <span className="font-mono font-bold text-cyber-blue text-sm">
            {summary.average_cvss} / 10.0
          </span>
        </div>
        <div className="flex items-center justify-between px-3 py-1">
          <span className="text-slate-400">Scanner Tools Aggregated:</span>
          <span className="font-mono text-slate-200">
            {Object.keys(summary.scanners_count).join(', ')} ({summary.total} total)
          </span>
        </div>
      </div>
    </div>
  );
};
