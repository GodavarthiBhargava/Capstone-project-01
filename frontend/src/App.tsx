import React, { useState, useEffect, useCallback } from 'react';
import { Header } from './components/Header';
import { SummaryCards } from './components/SummaryCards';
import { CvssVsRiskExplainer } from './components/CvssVsRiskExplainer';
import { AnalyticsGrid } from './components/AnalyticsGrid';
import { FilterBar } from './components/FilterBar';
import { FindingsTable } from './components/FindingsTable';
import { FindingDetailModal } from './components/FindingDetailModal';
import { LoadingState } from './components/LoadingState';
import { ErrorState } from './components/ErrorState';
import {
  getHealth,
  getSummary,
  getFindings,
  getPriorityStats,
  getScannerStats,
} from './api/vulnerabilities';
import {
  FindingResponse,
  SummaryResponse,
  StatItem,
  HealthResponse,
  FilterParams,
} from './types/vulnerability';

export const App: React.FC = () => {
  // Global dashboard state
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [priorityStats, setPriorityStats] = useState<StatItem[]>([]);
  const [scannerStats, setScannerStats] = useState<StatItem[]>([]);

  // Findings table state
  const [findings, setFindings] = useState<FindingResponse[]>([]);
  const [totalFindings, setTotalFindings] = useState<number>(0);
  const [totalPages, setTotalPages] = useState<number>(1);
  const [selectedFinding, setSelectedFinding] = useState<FindingResponse | null>(null);

  // Loading & error state
  const [initialLoading, setInitialLoading] = useState<boolean>(true);
  const [tableLoading, setTableLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Active filter parameters
  const [filters, setFilters] = useState<FilterParams>({
    page: 1,
    page_size: 20,
    priority: 'ALL',
    severity: 'ALL',
    scanner: 'ALL',
    search: '',
    sort_by: 'ai_risk_score',
    sort_order: 'desc',
  });

  // Load high-level analytics & metrics
  const loadAnalytics = useCallback(async () => {
    try {
      setError(null);
      const [healthData, summaryData, prioStats, scnrStats] = await Promise.all([
        getHealth(),
        getSummary(),
        getPriorityStats(),
        getScannerStats(),
      ]);
      setHealth(healthData);
      setSummary(summaryData);
      setPriorityStats(prioStats);
      setScannerStats(scnrStats);
    } catch (err: any) {
      console.error('Error loading analytics:', err);
      setError('Unable to connect to security API. Ensure backend is running at http://localhost:8000.');
    }
  }, []);

  // Load paginated findings based on active filters
  const loadFindings = useCallback(async (currentFilters: FilterParams) => {
    try {
      setTableLoading(true);
      const data = await getFindings(currentFilters);
      setFindings(data.items);
      setTotalFindings(data.total);
      setTotalPages(data.total_pages);
    } catch (err: any) {
      console.error('Error fetching findings:', err);
      setError('Failed to fetch vulnerability findings from backend database.');
    } finally {
      setTableLoading(false);
    }
  }, []);

  // Initial load
  useEffect(() => {
    const initialize = async () => {
      setInitialLoading(true);
      await loadAnalytics();
      await loadFindings(filters);
      setInitialLoading(false);
    };
    initialize();
  }, [loadAnalytics]);

  // Fetch findings when filters change
  useEffect(() => {
    if (!initialLoading) {
      loadFindings(filters);
    }
  }, [filters, loadFindings, initialLoading]);

  // Filter handlers
  const handleFilterChange = (newFilters: Partial<FilterParams>) => {
    setFilters((prev) => ({ ...prev, ...newFilters }));
  };

  const handleResetFilters = () => {
    setFilters({
      page: 1,
      page_size: 20,
      priority: 'ALL',
      severity: 'ALL',
      scanner: 'ALL',
      search: '',
      sort_by: 'ai_risk_score',
      sort_order: 'desc',
    });
  };

  const handlePriorityCardClick = (priority: string) => {
    setFilters((prev) => ({
      ...prev,
      priority,
      page: 1,
    }));
  };

  const handlePageChange = (page: number) => {
    setFilters((prev) => ({ ...prev, page }));
  };

  const handleRefresh = async () => {
    setInitialLoading(true);
    await loadAnalytics();
    await loadFindings(filters);
    setInitialLoading(false);
  };

  return (
    <div className="min-h-screen bg-[#080c14] text-slate-100 flex flex-col font-sans">
      {/* Top SOC Navbar */}
      <Header
        health={health}
        onRefresh={handleRefresh}
        loading={initialLoading || tableLoading}
      />

      {/* Main Dashboard Canvas */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {error ? (
          <ErrorState message={error} onRetry={handleRefresh} />
        ) : initialLoading ? (
          <LoadingState />
        ) : (
          <>
            {/* 1. Summary Cards (Total, Critical, High, Medium, Low) */}
            <section aria-label="Security Posture Summary">
              <SummaryCards
                summary={summary}
                onFilterPriority={handlePriorityCardClick}
                selectedPriority={filters.priority}
              />
            </section>

            {/* 2. Conceptual Explainer: CVSS vs AI Risk Score */}
            <section aria-label="Methodology Overview">
              <CvssVsRiskExplainer />
            </section>

            {/* 3. Visual Analytics Charts */}
            <section aria-label="Visual Analytics Charts">
              <AnalyticsGrid
                priorityStats={priorityStats}
                scannerStats={scannerStats}
                summary={summary}
              />
            </section>

            {/* 4. Filter & Search Controls */}
            <section aria-label="Findings Filters">
              <FilterBar
                filters={filters}
                onFilterChange={handleFilterChange}
                onReset={handleResetFilters}
                totalFindings={totalFindings}
              />
            </section>

            {/* 5. Findings Table & Inspector */}
            <section aria-label="Vulnerability Findings Table">
              <FindingsTable
                findings={findings}
                loading={tableLoading}
                currentPage={filters.page}
                pageSize={filters.page_size}
                totalFindings={totalFindings}
                totalPages={totalPages}
                onPageChange={handlePageChange}
                onSelectFinding={(f) => setSelectedFinding(f)}
              />
            </section>
          </>
        )}
      </main>

      {/* Finding Detail Modal Inspector */}
      {selectedFinding && (
        <FindingDetailModal
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
        />
      )}

      {/* Footer */}
      <footer className="border-t border-surface-border/60 py-4 px-6 text-center text-xs text-slate-400 bg-surface/40">
        AI-Driven DevSecOps Framework &bull; Final Capstone Implementation &bull; Review-2 Live Demonstration
      </footer>
    </div>
  );
};

export default App;
