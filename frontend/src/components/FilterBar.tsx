import React from 'react';
import { Search, RotateCcw, SlidersHorizontal } from 'lucide-react';
import { AssetItem, FilterParams, StatItem } from '../types/vulnerability';
import { Panel } from './ui/Hud';

interface FilterBarProps {
  filters: FilterParams;
  onFilterChange: (newFilters: Partial<FilterParams>) => void;
  onReset: () => void;
  totalFindings: number;
  /** Projects discovered from real scans. */
  assets?: AssetItem[];
  priorityStats?: StatItem[];
  scannerStats?: StatItem[];
}

const SCANNER_LABELS: Record<string, string> = {
  trivy: 'TRIVY',
  'npm-audit': 'NPM-AUDIT',
  semgrep: 'SEMGREP',
  trufflehog: 'TRUFFLEHOG',
};

const selectClass =
  'px-2 py-1 bg-[#0b2718] border border-phos-700 text-[12.5px] uppercase tracking-wider text-phos-300 ' +
  'focus:outline-none focus:border-phos-glow hover:border-phos-500 transition-colors';

export const FilterBar: React.FC<FilterBarProps> = ({
  filters,
  onFilterChange,
  onReset,
  totalFindings,
  assets = [],
  priorityStats = [],
  scannerStats = [],
}) => {
  const countFor = (stats: StatItem[], name: string): string => {
    const match = stats.find((s) => s.name?.toUpperCase() === name.toUpperCase());
    return match ? ` [${match.value}]` : '';
  };

  const scannerOptions =
    scannerStats.length > 0
      ? scannerStats.map((s) => ({
          value: s.name,
          label: `${SCANNER_LABELS[s.name] || s.name.toUpperCase()} [${s.value}]`,
        }))
      : Object.entries(SCANNER_LABELS).map(([value, label]) => ({ value, label }));

  const activeChips = [
    filters.priority && filters.priority !== 'ALL' ? `PRIORITY=${filters.priority}` : null,
    filters.severity && filters.severity !== 'ALL' ? `SEVERITY=${filters.severity}` : null,
    filters.scanner && filters.scanner !== 'ALL' ? `SCANNER=${filters.scanner}` : null,
    filters.search ? `QUERY="${filters.search}"` : null,
  ].filter(Boolean) as string[];

  return (
    <Panel title="Query Filters" icon={SlidersHorizontal} bodyClassName="p-4 space-y-3">
      <div className="flex flex-col xl:flex-row xl:items-center gap-3">
        {/* Search */}
        <div className="relative flex-1 min-w-0">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-phos-600 pointer-events-none" />
          <input
            type="text"
            placeholder="grep findings :: cve, title, package, description..."
            value={filters.search || ''}
            onChange={(e) => onFilterChange({ search: e.target.value, page: 1 })}
            spellCheck={false}
            className="w-full pl-8 pr-3 py-1.5 bg-[#0b2718] border border-phos-700 text-[13.5px] text-phos-200 placeholder:text-phos-500 focus:outline-none focus:border-phos-glow transition-colors"
          />
        </div>

        {/* Dropdowns */}
        <div className="flex flex-wrap items-center gap-2">
          <Field label="Target">
            <select
              value={filters.asset || 'ALL'}
              onChange={(e) => onFilterChange({ asset: e.target.value, page: 1 })}
              className={`${selectClass} !text-phos-glow !border-phos-500`}
            >
              <option value="ALL">ALL_TARGETS</option>
              {assets.map((asset) => (
                <option key={asset.asset_name} value={asset.asset_name}>
                  {asset.asset_name.toUpperCase()} [{asset.count}]
                </option>
              ))}
            </select>
          </Field>

          <Field label="Priority">
            <select
              value={filters.priority || 'ALL'}
              onChange={(e) => onFilterChange({ priority: e.target.value, page: 1 })}
              className={selectClass}
            >
              <option value="ALL">ALL</option>
              <option value="CRITICAL">CRITICAL{countFor(priorityStats, 'CRITICAL')}</option>
              <option value="HIGH">HIGH{countFor(priorityStats, 'HIGH')}</option>
              <option value="MEDIUM">MEDIUM{countFor(priorityStats, 'MEDIUM')}</option>
              <option value="LOW">LOW{countFor(priorityStats, 'LOW')}</option>
            </select>
          </Field>

          <Field label="Severity">
            <select
              value={filters.severity || 'ALL'}
              onChange={(e) => onFilterChange({ severity: e.target.value, page: 1 })}
              className={selectClass}
            >
              <option value="ALL">ALL</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </Field>

          <Field label="Engine">
            <select
              value={filters.scanner || 'ALL'}
              onChange={(e) => onFilterChange({ scanner: e.target.value, page: 1 })}
              className={selectClass}
            >
              <option value="ALL">ALL</option>
              {scannerOptions.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Sort">
            <select
              value={`${filters.sort_by}:${filters.sort_order}`}
              onChange={(e) => {
                const [sort_by, sort_order] = e.target.value.split(':') as [string, 'asc' | 'desc'];
                onFilterChange({ sort_by, sort_order, page: 1 });
              }}
              className={selectClass}
            >
              <option value="ai_risk_score:desc">AI_RISK DESC</option>
              <option value="ai_risk_score:asc">AI_RISK ASC</option>
              <option value="cvss:desc">CVSS DESC</option>
              <option value="cvss:asc">CVSS ASC</option>
              <option value="created_at:desc">NEWEST</option>
            </select>
          </Field>

          <button
            onClick={onReset}
            title="Reset all filters"
            className="flex items-center gap-1 px-2 py-1 border border-phos-700 text-[12.5px] font-bold uppercase tracking-wider text-phos-500 hover:text-phos-glow hover:border-phos-glow transition-all"
          >
            <RotateCcw className="w-3 h-3" />
            Reset
          </button>
        </div>
      </div>

      {/* Active query summary */}
      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-phos-700/50 text-[12.5px]">
        <span className="text-phos-600 uppercase tracking-wider">
          Matched:{' '}
          <span className="text-phos-glow font-bold glow-soft">{totalFindings}</span> records
        </span>
        <span className="text-phos-500">│</span>
        {activeChips.length === 0 ? (
          <span className="text-phos-500 uppercase tracking-wider">no filters applied</span>
        ) : (
          activeChips.map((chip) => (
            <span
              key={chip}
              className="px-1.5 py-0.5 border border-phos-700 bg-phos-glow/5 text-phos-400 uppercase tracking-wider"
            >
              {chip}
            </span>
          ))
        )}
      </div>
    </Panel>
  );
};

const Field: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <label className="flex items-center gap-1.5">
    <span className="hidden sm:inline text-[12px] uppercase tracking-[0.09em] text-phos-600">
      {label}
    </span>
    {children}
  </label>
);
