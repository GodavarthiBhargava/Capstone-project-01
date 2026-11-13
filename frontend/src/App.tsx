import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { ScanLine } from 'lucide-react';
import { Header, AppView } from './components/Header';
import { TargetSelector } from './components/TargetSelector';
import { SummaryCards } from './components/SummaryCards';
import { CvssVsRiskExplainer } from './components/CvssVsRiskExplainer';
import { AnalyticsGrid } from './components/AnalyticsGrid';
import { FilterBar } from './components/FilterBar';
import { FindingsTable } from './components/FindingsTable';
import { FindingDetailModal } from './components/FindingDetailModal';
import { LoadingState } from './components/LoadingState';
import { ErrorState } from './components/ErrorState';
import { ScanCenter } from './components/ScanCenter';
import {
  getHealth,
  getSummary,
  getFindings,
  getPriorityStats,
  getScannerStats,
  getAssetBreakdown,
} from './api/vulnerabilities';
import {
  FindingResponse,
  SummaryResponse,
  StatItem,
  HealthResponse,
  FilterParams,
  AssetBreakdown,
} from './types/vulnerability';

const BASE_FILTERS: FilterParams = {
  page: 1,
  page_size: 20,
  asset: 'ALL',
  priority: 'ALL',
  severity: 'ALL',
  scanner: 'ALL',
  search: '',
  sort_by: 'ai_risk_score',
  sort_order: 'desc',
};

export const App: React.FC = () => {
  const [view, setView] = useState<AppView>('scan');
  const [scanRunning, setScanRunning] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [priorityStats, setPriorityStats] = useState<StatItem[]>([]);
  const [scannerStats, setScannerStats] = useState<StatItem[]>([]);
  const [breakdown, setBreakdown] = useState<AssetBreakdown[]>([]);

  const [findings, setFindings] = useState<FindingResponse[]>([]);
  const [totalFindings, setTotalFindings] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [selectedFinding, setSelectedFinding] = useState<FindingResponse | null>(null);

  const [initialLoading, setInitialLoading] = useState(true);
  const [tableLoading, setTableLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [filters, setFilters] = useState<FilterParams>(BASE_FILTERS);

  /** Simple asset list for the filter dropdown, derived from the breakdown. */
  const assetItems = useMemo(
    () => breakdown.map((a) => ({ asset_name: a.asset_name, count: a.total })),
    [breakdown]
  );

  // -------------------------------------------------------------- loaders

  const loadAnalytics = useCallback(async (asset?: string) => {
    try {
      setError(null);
      const [healthData, summaryData, prioStats, scnrStats, assetBreakdown] = await Promise.all([
        getHealth(),
        getSummary(asset),
        getPriorityStats(asset),
        getScannerStats(asset),
        getAssetBreakdown(),
      ]);
      setHealth(healthData);
      setSummary(summaryData);
      setPriorityStats(prioStats);
      setScannerStats(scnrStats);
      setBreakdown(assetBreakdown);
      return assetBreakdown;
    } catch (err) {
      console.error('Error loading analytics:', err);
      setError('Unable to reach the findings API. Ensure the backend is running on port 8000.');
      return [];
    }
  }, []);

  const loadFindings = useCallback(async (currentFilters: FilterParams) => {
    try {
      setTableLoading(true);
      const data = await getFindings(currentFilters);
      setFindings(data.items);
      setTotalFindings(data.total);
      setTotalPages(data.total_pages);
    } catch (err) {
      console.error('Error fetching findings:', err);
      setError('Failed to fetch findings from the backend database.');
    } finally {
      setTableLoading(false);
    }
  }, []);

  // ---------------------------------------------------------- bootstrap
  // The dashboard opens on ONE project (the most recently scanned) rather
  // than a combined portfolio total.
  useEffect(() => {
    (async () => {
      setInitialLoading(true);
      const assets = await loadAnalytics(undefined);

      let startingAsset = 'ALL';
      if (assets.length > 0) {
        const newest = [...assets].sort((a, b) =>
          (b.last_scanned || '').localeCompare(a.last_scanned || '')
        )[0];
        startingAsset = newest?.asset_name ?? assets[0].asset_name;
      }

      const startFilters = { ...BASE_FILTERS, asset: startingAsset };
      setFilters(startFilters);

      if (startingAsset !== 'ALL') {
        await loadAnalytics(startingAsset);
      }
      await loadFindings(startFilters);
      setInitialLoading(false);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Findings follow the filters
  useEffect(() => {
    if (!initialLoading) loadFindings(filters);
  }, [filters, loadFindings, initialLoading]);

  // Analytics follow the selected project
  useEffect(() => {
    if (!initialLoading) loadAnalytics(filters.asset);
  }, [filters.asset, loadAnalytics, initialLoading]);

  // ---------------------------------------------------------- handlers

  const handleFilterChange = (next: Partial<FilterParams>) =>
    setFilters((prev) => ({ ...prev, ...next }));

  const handleResetFilters = () =>
    setFilters((prev) => ({ ...BASE_FILTERS, asset: prev.asset }));

  const handleSelectTarget = (asset: string) =>
    setFilters((prev) => ({ ...prev, asset, priority: 'ALL', page: 1 }));

  const handlePriorityCardClick = (priority: string) =>
    setFilters((prev) => ({ ...prev, priority, page: 1 }));

  const handlePageChange = (page: number) => setFilters((prev) => ({ ...prev, page }));

  const refreshAll = useCallback(
    async (asset?: string) => {
      const next = asset !== undefined ? { ...filters, asset, page: 1 } : filters;
      setInitialLoading(true);
      await loadAnalytics(next.asset);
      await loadFindings(next);
      if (asset !== undefined) setFilters(next);
      setInitialLoading(false);
    },
    [filters, loadAnalytics, loadFindings]
  );

  const handleRefresh = () => void refreshAll();

  /** Scan finished → open that project's own dashboard. */
  const handleViewDashboard = useCallback(
    (asset: string) => {
      setView('dashboard');
      void refreshAll(asset || 'ALL');
    },
    [refreshAll]
  );

  const handleScanCompleted = useCallback(
    (_asset: string) => {
      void loadAnalytics(filters.asset);
      void loadFindings(filters);
    },
    [filters, loadAnalytics, loadFindings]
  );

  const activeAsset = filters.asset || 'ALL';
  const dashboardEmpty = !error && !initialLoading && breakdown.length === 0;

  return (
    <div className="min-h-screen flex flex-col">
      {/* CRT atmosphere */}
      <div className="crt-overlay" aria-hidden="true" />
      <div className="scanbeam" aria-hidden="true" />

      <Header
        health={health}
        onRefresh={handleRefresh}
        loading={initialLoading || tableLoading}
        view={view}
        onViewChange={setView}
        activeAsset={activeAsset}
        findingsInScope={summary?.total}
        scanRunning={scanRunning}
      />

      <main className="flex-1 max-w-[1600px] w-full mx-auto px-3 sm:px-4 py-4">
        {/* ------------------------------------------------- scan console */}
        <div className={view === 'scan' ? 'block' : 'hidden'}>
          <ScanCenter
            onViewDashboard={handleViewDashboard}
            onScanCompleted={handleScanCompleted}
            onRunningChange={setScanRunning}
          />
        </div>

        {/* ---------------------------------------------- risk dashboard */}
        <div className={view === 'dashboard' ? 'block space-y-2.5' : 'hidden'}>
          {error ? (
            <ErrorState message={error} onRetry={handleRefresh} />
          ) : initialLoading ? (
            <LoadingState />
          ) : dashboardEmpty ? (
            <div className="hud px-6 py-16 text-center">
              <span className="hud-corners" aria-hidden="true" />
              <ScanLine className="w-8 h-8 mx-auto text-phos-glow animate-pulse" />
              <p className="text-[12px] font-bold uppercase tracking-[0.22em] text-phos-glow glow mt-3">
                no targets indexed
              </p>
              <p className="text-[11px] text-phos-600 mt-2 max-w-md mx-auto leading-relaxed">
                The dashboard populates automatically once a repository has been scanned. Switch to
                the scan console, supply a Git URL, and the pipeline handles the rest.
              </p>
              <button
                onClick={() => setView('scan')}
                className="mt-5 inline-flex items-center gap-2 px-5 py-2 border-2 border-phos-glow bg-phos-glow/10 text-[10.5px] font-bold uppercase tracking-[0.16em] text-phos-glow hover:bg-phos-glow/20 hover:shadow-phos-lg transition-all"
              >
                <ScanLine className="w-3.5 h-3.5" />
                open scan console
              </button>
            </div>
          ) : (
            <>
              {/* Per-project selector drives everything below it */}
              <TargetSelector
                assets={breakdown}
                selected={activeAsset}
                onSelect={handleSelectTarget}
              />

              <SummaryCards
                summary={summary}
                onFilterPriority={handlePriorityCardClick}
                selectedPriority={filters.priority}
                assetLabel={activeAsset === 'ALL' ? 'ALL_TARGETS' : activeAsset}
              />

              <CvssVsRiskExplainer />

              <AnalyticsGrid
                priorityStats={priorityStats}
                scannerStats={scannerStats}
                summary={summary}
                assetLabel={activeAsset === 'ALL' ? 'ALL_TARGETS' : activeAsset}
              />

              <FilterBar
                filters={filters}
                onFilterChange={handleFilterChange}
                onReset={handleResetFilters}
                totalFindings={totalFindings}
                assets={assetItems}
                priorityStats={priorityStats}
                scannerStats={scannerStats}
              />

              <FindingsTable
                findings={findings}
                loading={tableLoading}
                currentPage={filters.page}
                pageSize={filters.page_size}
                totalFindings={totalFindings}
                totalPages={totalPages}
                onPageChange={handlePageChange}
                onSelectFinding={setSelectedFinding}
              />
            </>
          )}
        </div>
      </main>

      {selectedFinding && (
        <FindingDetailModal
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
        />
      )}

      <footer className="border-t border-phos-700/60 py-2.5 px-4 text-center text-[9.5px] uppercase tracking-[0.18em] text-phos-700">
        ai-devsecops framework · clone → scan → normalize → ai_score → prioritize
      </footer>
    </div>
  );
};

export default App;
