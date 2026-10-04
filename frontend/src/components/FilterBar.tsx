import React from 'react';
import { Search, Filter, RotateCcw, ArrowUpDown } from 'lucide-react';
import { FilterParams } from '../types/vulnerability';

interface FilterBarProps {
  filters: FilterParams;
  onFilterChange: (newFilters: Partial<FilterParams>) => void;
  onReset: () => void;
  totalFindings: number;
}

export const FilterBar: React.FC<FilterBarProps> = ({
  filters,
  onFilterChange,
  onReset,
  totalFindings,
}) => {
  return (
    <div className="p-4 rounded-xl bg-surface-card border border-surface-border shadow-sm space-y-3">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        {/* Search Input */}
        <div className="relative flex-1">
          <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
            <Search className="w-4 h-4" />
          </div>
          <input
            type="text"
            placeholder="Search CVE ID, finding ID, title, package, or description..."
            value={filters.search || ''}
            onChange={(e) => onFilterChange({ search: e.target.value, page: 1 })}
            className="w-full pl-10 pr-4 py-2 bg-slate-900 border border-slate-700/80 rounded-lg text-xs sm:text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyber-blue focus:border-cyber-blue transition-colors"
          />
        </div>

        {/* Dropdown Filters & Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Priority Dropdown */}
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-slate-400 hidden sm:inline">Priority:</span>
            <select
              value={filters.priority || 'ALL'}
              onChange={(e) => onFilterChange({ priority: e.target.value, page: 1 })}
              className="px-2.5 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyber-blue"
            >
              <option value="ALL">All Priorities</option>
              <option value="CRITICAL">Critical (12)</option>
              <option value="HIGH">High (93)</option>
              <option value="MEDIUM">Medium (167)</option>
              <option value="LOW">Low (7)</option>
            </select>
          </div>

          {/* Severity Dropdown */}
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-slate-400 hidden sm:inline">Severity:</span>
            <select
              value={filters.severity || 'ALL'}
              onChange={(e) => onFilterChange({ severity: e.target.value, page: 1 })}
              className="px-2.5 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyber-blue"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFO">Info</option>
            </select>
          </div>

          {/* Scanner Dropdown */}
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-slate-400 hidden sm:inline">Scanner:</span>
            <select
              value={filters.scanner || 'ALL'}
              onChange={(e) => onFilterChange({ scanner: e.target.value, page: 1 })}
              className="px-2.5 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyber-blue"
            >
              <option value="ALL">All Scanners</option>
              <option value="trivy">Trivy (126)</option>
              <option value="npm-audit">npm audit (83)</option>
              <option value="semgrep">Semgrep (67)</option>
              <option value="trufflehog">TruffleHog (3)</option>
            </select>
          </div>

          {/* Sort By Dropdown */}
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-slate-400 hidden sm:inline">Sort:</span>
            <select
              value={`${filters.sort_by}:${filters.sort_order}`}
              onChange={(e) => {
                const [sort_by, sort_order] = e.target.value.split(':') as [string, 'asc' | 'desc'];
                onFilterChange({ sort_by, sort_order, page: 1 });
              }}
              className="px-2.5 py-1.5 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyber-blue"
            >
              <option value="ai_risk_score:desc">AI Risk (Highest First)</option>
              <option value="ai_risk_score:asc">AI Risk (Lowest First)</option>
              <option value="cvss:desc">CVSS Score (Highest First)</option>
              <option value="cvss:asc">CVSS Score (Lowest First)</option>
              <option value="created_at:desc">Recently Discovered</option>
            </select>
          </div>

          {/* Reset Filters */}
          <button
            onClick={onReset}
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-300 transition-colors border border-slate-700"
            title="Reset all filters"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Reset</span>
          </button>
        </div>
      </div>

      {/* Active Filter Indicators */}
      <div className="flex items-center justify-between text-xs text-slate-400 pt-1 border-t border-surface-border/50">
        <div>
          Showing filtered results: <strong className="text-white font-mono">{totalFindings}</strong> matching findings
        </div>
        <div className="flex items-center gap-2">
          {filters.priority && filters.priority !== 'ALL' && (
            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700">
              Priority: {filters.priority}
            </span>
          )}
          {filters.scanner && filters.scanner !== 'ALL' && (
            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700">
              Scanner: {filters.scanner}
            </span>
          )}
          {filters.search && (
            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700">
              Query: "{filters.search}"
            </span>
          )}
        </div>
      </div>
    </div>
  );
};
