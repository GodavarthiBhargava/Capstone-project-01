import React from 'react';
import { Crosshair, Layers, Clock } from 'lucide-react';
import { AssetBreakdown } from '../types/vulnerability';
import { Panel, Meter, SEV_COLORS } from './ui/Hud';

interface TargetSelectorProps {
  assets: AssetBreakdown[];
  selected: string;
  onSelect: (asset: string) => void;
}

const ago = (iso: string | null): string => {
  if (!iso) return 'n/a';
  const ts = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`).getTime();
  if (Number.isNaN(ts)) return 'n/a';
  const minutes = Math.max(0, Math.round((Date.now() - ts) / 60000));
  if (minutes < 1) return 'now';
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h`;
  return `${Math.round(hours / 24)}d`;
};

/**
 * Project picker. Each scanned repository is its own analysis target with its
 * own totals, so the operator selects one project and every metric below is
 * scoped to it. "ALL_TARGETS" remains available as an explicit portfolio view.
 */
export const TargetSelector: React.FC<TargetSelectorProps> = ({
  assets,
  selected,
  onSelect,
}) => {
  const portfolio = assets.reduce(
    (acc, a) => ({
      total: acc.total + a.total,
      critical: acc.critical + a.critical,
      high: acc.high + a.high,
    }),
    { total: 0, critical: 0, high: 0 }
  );

  return (
    <Panel
      title="Select Analysis Target"
      icon={Crosshair}
      meta={
        <span className="text-[12.5px] text-phos-600 uppercase tracking-wider">
          {assets.length} project{assets.length === 1 ? '' : 's'} indexed
        </span>
      }
      bodyClassName="p-4"
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
        {/* Portfolio view, explicitly opt-in */}
        <button
          onClick={() => onSelect('ALL')}
          aria-pressed={selected === 'ALL'}
          className={[
            'relative text-left p-2.5 border transition-all group',
            selected === 'ALL'
              ? 'border-phos-glow bg-phos-glow/10 shadow-phos'
              : 'border-phos-700/60 bg-phos-900/40 hover:border-phos-500/70 hover:bg-phos-glow/5',
          ].join(' ')}
        >
          <div className="flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-phos-500" />
            <span
              className={`text-[13.5px] font-bold uppercase tracking-[0.09em] ${
                selected === 'ALL' ? 'text-phos-glow glow-soft' : 'text-phos-300'
              }`}
            >
              ALL_TARGETS
            </span>
          </div>
          <p className="text-[12px] text-phos-600 mt-1 uppercase tracking-wider">
            Combined portfolio view
          </p>
          <div className="flex items-baseline gap-2 mt-2">
            <span className="text-2xl font-bold text-phos-200 leading-none">
              {portfolio.total}
            </span>
            <span className="text-[12px] text-phos-600 uppercase">findings</span>
            <span className="ml-auto text-[12.5px] font-bold" style={{ color: SEV_COLORS.CRITICAL }}>
              {portfolio.critical} CRIT
            </span>
          </div>
        </button>

        {/* One card per scanned project */}
        {assets.map((asset) => {
          const active = selected === asset.asset_name;
          const risk = asset.average_ai_risk_score;
          const riskColor =
            risk >= 8
              ? SEV_COLORS.CRITICAL
              : risk >= 6
              ? SEV_COLORS.HIGH
              : risk >= 4
              ? SEV_COLORS.MEDIUM
              : SEV_COLORS.LOW;

          return (
            <button
              key={asset.asset_name}
              onClick={() => onSelect(asset.asset_name)}
              aria-pressed={active}
              className={[
                'relative text-left p-2.5 border transition-all',
                active
                  ? 'border-phos-glow bg-phos-glow/10 shadow-phos'
                  : 'border-phos-700/60 bg-phos-900/40 hover:border-phos-500/70 hover:bg-phos-glow/5',
              ].join(' ')}
            >
              {active && (
                <>
                  <span className="absolute -top-px -left-px w-2.5 h-2.5 border-t-2 border-l-2 border-phos-glow" />
                  <span className="absolute -bottom-px -right-px w-2.5 h-2.5 border-b-2 border-r-2 border-phos-glow" />
                </>
              )}

              <div className="flex items-center gap-1.5">
                <span
                  className="w-1.5 h-1.5 shrink-0"
                  style={{ background: riskColor, boxShadow: `0 0 6px ${riskColor}` }}
                />
                <span
                  className={`text-[13.5px] font-bold uppercase tracking-[0.1em] truncate ${
                    active ? 'text-phos-glow glow-soft' : 'text-phos-300'
                  }`}
                >
                  {asset.asset_name}
                </span>
                <span className="ml-auto flex items-center gap-1 text-[11.5px] text-phos-500 shrink-0">
                  <Clock className="w-2.5 h-2.5" />
                  {ago(asset.last_scanned)}
                </span>
              </div>

              <div className="flex items-baseline gap-2 mt-2">
                <span className="text-2xl font-bold text-phos-200 leading-none">
                  {asset.total}
                </span>
                <span className="text-[12px] text-phos-600 uppercase">findings</span>
                <span
                  className="ml-auto text-[12.5px] font-bold font-mono"
                  style={{ color: riskColor }}
                >
                  RISK {risk.toFixed(2)}
                </span>
              </div>

              {/* Per-project priority split */}
              <div className="grid grid-cols-4 gap-1 mt-2">
                {(
                  [
                    ['CRIT', asset.critical, SEV_COLORS.CRITICAL],
                    ['HIGH', asset.high, SEV_COLORS.HIGH],
                    ['MED', asset.medium, SEV_COLORS.MEDIUM],
                    ['LOW', asset.low, SEV_COLORS.LOW],
                  ] as Array<[string, number, string]>
                ).map(([label, value, color]) => (
                  <div key={label}>
                    <div className="flex items-baseline justify-between">
                      <span className="text-[11px] uppercase text-phos-500">{label}</span>
                      <span className="text-[12.5px] font-bold" style={{ color }}>
                        {value}
                      </span>
                    </div>
                    <Meter
                      value={value}
                      max={Math.max(1, asset.total)}
                      color={color}
                      className="mt-0.5 !h-1"
                    />
                  </div>
                ))}
              </div>
            </button>
          );
        })}
      </div>
    </Panel>
  );
};
