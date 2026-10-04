import React from 'react';
import { ShieldAlert, Database, Cpu, RefreshCw, Activity } from 'lucide-react';
import { HealthResponse } from '../types/vulnerability';

interface HeaderProps {
  health: HealthResponse | null;
  onRefresh: () => void;
  loading: boolean;
}

export const Header: React.FC<HeaderProps> = ({ health, onRefresh, loading }) => {
  const isHealthy = health?.status === 'ok' && health?.database === 'connected';

  return (
    <header className="border-b border-surface-border bg-surface/90 backdrop-blur-md sticky top-0 z-40 px-6 py-4 shadow-lg">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        {/* Left: Branding */}
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-gradient-to-br from-cyber-red/20 via-cyber-amber/10 to-transparent border border-cyber-red/30 text-cyber-red shadow-inner">
            <ShieldAlert className="w-7 h-7" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
                AI-DevSecOps
                <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-cyber-blue/15 text-cyber-blue border border-cyber-blue/30 uppercase tracking-wider">
                  Posture Dashboard
                </span>
              </h1>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Intelligent Vulnerability Prioritization & Context-Aware Risk Scoring Engine
            </p>
          </div>
        </div>

        {/* Right: Operational Status Badges & Refresh */}
        <div className="flex items-center flex-wrap gap-2.5">
          {/* DB Health Status */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface-card border border-surface-border text-xs">
            <span className="relative flex h-2 w-2">
              <span
                className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                  isHealthy ? 'bg-emerald-400' : 'bg-red-400'
                }`}
              />
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  isHealthy ? 'bg-emerald-500' : 'bg-red-500'
                }`}
              />
            </span>
            <Database className="w-3.5 h-3.5 text-slate-400" />
            <span className="text-slate-300 font-medium">PostgreSQL:</span>
            <span className={isHealthy ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
              {health?.database?.toUpperCase() || 'CONNECTING...'}
            </span>
          </div>

          {/* Model Status */}
          <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface-card border border-surface-border text-xs text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-cyber-purple" />
            <span>RF Model:</span>
            <span className="text-cyber-purple font-mono font-semibold">R²=0.9956</span>
          </div>

          {/* Tracked Findings Count */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface-card border border-surface-border text-xs text-slate-300">
            <Activity className="w-3.5 h-3.5 text-cyber-cyan" />
            <span>Target:</span>
            <span className="text-cyber-cyan font-mono font-semibold">juice-shop (279)</span>
          </div>

          {/* Refresh Action */}
          <button
            onClick={onRefresh}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 active:bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200 transition-colors disabled:opacity-50"
            title="Refresh posture data"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyber-cyan' : ''}`} />
            <span>Sync</span>
          </button>
        </div>
      </div>
    </header>
  );
};
