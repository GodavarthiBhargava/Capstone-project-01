import React, { useEffect, useState } from 'react';
import { Terminal, Database, Cpu, RefreshCw, Crosshair, ScanLine, LayoutGrid } from 'lucide-react';
import { HealthResponse } from '../types/vulnerability';
import { Pulse } from './ui/Hud';

export type AppView = 'scan' | 'dashboard';

interface HeaderProps {
  health: HealthResponse | null;
  onRefresh: () => void;
  loading: boolean;
  view: AppView;
  onViewChange: (view: AppView) => void;
  /** Currently selected project. */
  activeAsset?: string;
  /** Finding count for the selected project only. */
  findingsInScope?: number;
  scanRunning?: boolean;
}

const TABS: Array<{ key: AppView; label: string; icon: React.ElementType }> = [
  { key: 'scan', label: 'SCAN_CONSOLE', icon: ScanLine },
  { key: 'dashboard', label: 'RISK_DASHBOARD', icon: LayoutGrid },
];

const useClock = (): string => {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  return now.toISOString().slice(11, 19);
};

export const Header: React.FC<HeaderProps> = ({
  health,
  onRefresh,
  loading,
  view,
  onViewChange,
  activeAsset = 'ALL',
  findingsInScope,
  scanRunning = false,
}) => {
  const clock = useClock();
  const isHealthy = health?.status === 'ok' && health?.database === 'connected';
  const target = activeAsset && activeAsset !== 'ALL' ? activeAsset : 'ALL_TARGETS';

  return (
    <header className="sticky top-0 z-40 border-b border-phos-700/60 bg-[#000503]/95 backdrop-blur-sm">
      {/* ---------------------------------------------------- top status bar */}
      <div className="border-b border-phos-700/40 px-4 py-1 flex items-center gap-3 text-[10px] uppercase tracking-[0.16em] text-phos-600 overflow-x-auto">
        <span className="flex items-center gap-1.5 text-phos-glow shrink-0">
          <Pulse ok={isHealthy} />
          {isHealthy ? 'LINK_ESTABLISHED' : 'LINK_DEGRADED'}
        </span>
        <span className="text-phos-700">│</span>
        <span className="shrink-0">NODE: LOCALHOST:8000</span>
        <span className="text-phos-700">│</span>
        <span className="shrink-0">ENGINE: RF_REGRESSOR R²=0.9956</span>
        <span className="text-phos-700 hidden md:inline">│</span>
        <span className="hidden md:inline shrink-0">PROTO: HTTPS/GIT</span>
        <span className="ml-auto shrink-0 font-bold text-phos-400">UTC {clock}</span>
      </div>

      {/* --------------------------------------------------------- identity */}
      <div className="px-4 py-3 flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="relative p-2 border border-phos-500/50 text-phos-glow shadow-phos animate-flicker">
            <Terminal className="w-5 h-5" />
            <span className="absolute -top-px -left-px w-2 h-2 border-t-2 border-l-2 border-phos-glow" />
            <span className="absolute -bottom-px -right-px w-2 h-2 border-b-2 border-r-2 border-phos-glow" />
          </div>
          <div className="min-w-0">
            <h1 className="text-base font-bold tracking-[0.18em] text-phos-glow glow whitespace-nowrap">
              AI-DEVSECOPS
              <span className="ml-2 text-[9px] tracking-[0.2em] text-phos-500 border border-phos-700 px-1.5 py-0.5">
                v2.0 // AUTOMATED THREAT SURFACE SCANNER
              </span>
            </h1>
            <p className="text-[10.5px] text-phos-600 mt-0.5 truncate">
              &gt; clone · scan · normalize · ai_score · prioritize
              <span className="caret" />
            </p>
          </div>
        </div>

        {/* ------------------------------------------------- telemetry chips */}
        <div className="flex items-center flex-wrap gap-2 lg:ml-auto">
          <Chip icon={Database} label="DB">
            <span className={isHealthy ? 'text-phos-glow' : 'text-sev-critical'}>
              {(health?.database || 'INIT').toUpperCase()}
            </span>
          </Chip>

          <Chip icon={Crosshair} label="TARGET">
            <span className="text-phos-glow">
              {target}
              {typeof findingsInScope === 'number' ? `[${findingsInScope}]` : ''}
            </span>
          </Chip>

          <Chip icon={Cpu} label="MODEL">
            <span className="text-phos-300">RF/5-FEAT</span>
          </Chip>

          <button
            onClick={onRefresh}
            disabled={loading}
            title="Re-query the findings database"
            className="flex items-center gap-1.5 px-2.5 py-1 border border-phos-500/50 text-[10px] font-bold uppercase tracking-[0.14em] text-phos-300 hover:bg-phos-glow/10 hover:text-phos-glow hover:shadow-phos transition-all disabled:opacity-40"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin text-phos-glow' : ''}`} />
            SYNC
          </button>
        </div>
      </div>

      {/* ------------------------------------------------------------- tabs */}
      <nav className="px-4 flex items-end gap-0" aria-label="Primary">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const active = view === tab.key;
          return (
            <button
              key={tab.key}
              onClick={() => onViewChange(tab.key)}
              aria-current={active ? 'page' : undefined}
              className={[
                'relative flex items-center gap-2 px-4 py-2 text-[11px] font-bold uppercase tracking-[0.16em] border border-b-0 transition-all',
                active
                  ? 'border-phos-500/60 bg-phos-glow/10 text-phos-glow glow-soft -mb-px'
                  : 'border-transparent text-phos-600 hover:text-phos-300 hover:bg-phos-glow/5',
              ].join(' ')}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
              {tab.key === 'scan' && scanRunning && (
                <Pulse className="ml-0.5" />
              )}
            </button>
          );
        })}
        <span className="flex-1 border-b border-phos-700/60 h-full" />
      </nav>
    </header>
  );
};

const Chip: React.FC<{
  icon: React.ElementType;
  label: string;
  children: React.ReactNode;
}> = ({ icon: Icon, label, children }) => (
  <div className="flex items-center gap-1.5 px-2.5 py-1 border border-phos-700/70 bg-phos-900/50 text-[10px] uppercase tracking-[0.12em]">
    <Icon className="w-3 h-3 text-phos-500" />
    <span className="text-phos-600">{label}:</span>
    <span className="font-bold">{children}</span>
  </div>
);
