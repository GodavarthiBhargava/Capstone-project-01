import React from 'react';
import { Shield, Flame, AlertTriangle, AlertOctagon, Info } from 'lucide-react';
import { SummaryResponse } from '../types/vulnerability';
import { Meter, SEV_COLORS } from './ui/Hud';

interface SummaryCardsProps {
  summary: SummaryResponse | null;
  onFilterPriority?: (priority: string) => void;
  selectedPriority?: string;
  /** Project these metrics belong to, rendered on the cards. */
  assetLabel?: string;
}

/**
 * Priority readout for ONE analysis target. The numbers always describe the
 * currently selected project, never a silent portfolio aggregate.
 */
export const SummaryCards: React.FC<SummaryCardsProps> = ({
  summary,
  onFilterPriority,
  selectedPriority,
  assetLabel = 'ALL_TARGETS',
}) => {
  if (!summary) {
    return (
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        {[...Array(5)].map((_, i) => (
          <div key={i} className="h-[104px] hud animate-pulse" />
        ))}
      </div>
    );
  }

  const total = Math.max(1, summary.total);

  const cards = [
    {
      id: 'ALL',
      label: 'Total Findings',
      value: summary.total,
      pct: 100,
      color: '#00ff95',
      icon: Shield,
      note: `AVG RISK ${summary.average_ai_risk_score.toFixed(2)}/10`,
    },
    {
      id: 'CRITICAL',
      label: 'Critical',
      value: summary.critical,
      pct: (summary.critical / total) * 100,
      color: SEV_COLORS.CRITICAL,
      icon: Flame,
      note: 'IMMEDIATE ACTION',
    },
    {
      id: 'HIGH',
      label: 'High',
      value: summary.high,
      pct: (summary.high / total) * 100,
      color: SEV_COLORS.HIGH,
      icon: AlertOctagon,
      note: 'SPRINT QUEUE',
    },
    {
      id: 'MEDIUM',
      label: 'Medium',
      value: summary.medium,
      pct: (summary.medium / total) * 100,
      color: SEV_COLORS.MEDIUM,
      icon: AlertTriangle,
      note: 'BACKLOG',
    },
    {
      id: 'LOW',
      label: 'Low',
      value: summary.low,
      pct: (summary.low / total) * 100,
      color: SEV_COLORS.LOW,
      icon: Info,
      note: 'MONITOR',
    },
  ];

  return (
    <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
      {cards.map((card) => {
        const Icon = card.icon;
        const active =
          (selectedPriority || 'ALL') === card.id ||
          (card.id === 'ALL' && (!selectedPriority || selectedPriority === 'ALL'));

        return (
          <button
            key={card.id}
            onClick={() => onFilterPriority?.(card.id)}
            aria-pressed={active}
            className={[
              'hud text-left p-3 transition-all group',
              active ? 'shadow-phos' : 'hover:shadow-phos',
            ].join(' ')}
            style={active ? { borderColor: `${card.color}99` } : undefined}
          >
            <span className="hud-corners" aria-hidden="true" />

            <div className="flex items-start justify-between">
              <div className="min-w-0">
                <p className="text-[12px] font-bold uppercase tracking-[0.11em] text-phos-600">
                  {card.label}
                </p>
                <p className="text-[11px] text-phos-500 mt-0.5 truncate font-mono">
                  {assetLabel}
                </p>
              </div>
              <Icon className="w-4 h-4 shrink-0" style={{ color: card.color }} />
            </div>

            <div className="flex items-baseline gap-1.5 mt-2">
              <span
                className="text-3xl font-bold leading-none tabular-nums"
                style={{ color: card.color, textShadow: `0 0 12px ${card.color}66` }}
              >
                {card.value}
              </span>
              {card.id !== 'ALL' && (
                <span className="text-[12.5px] font-bold text-phos-600">
                  {card.pct.toFixed(1)}%
                </span>
              )}
            </div>

            <Meter
              value={card.pct}
              color={card.color}
              className="mt-2"
            />

            <div className="mt-2">
              <span className="text-[11.5px] uppercase tracking-[0.08em] text-phos-500">
                {card.note}
              </span>
            </div>
          </button>
        );
      })}
    </div>
  );
};
