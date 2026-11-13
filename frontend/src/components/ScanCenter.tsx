import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ScanLauncher } from './scan/ScanLauncher';
import { ScanProgress } from './scan/ScanProgress';
import { ScanHistory } from './scan/ScanHistory';
import {
  deleteScan,
  getScan,
  getTooling,
  listScans,
  rerunScan,
  scanErrorMessage,
  startScan,
} from '../api/scans';
import {
  ScanJob,
  ScanJobSummary,
  ScannerKey,
  ToolingStatus,
  isTerminal,
} from '../types/scan';

const POLL_INTERVAL_MS = 1500;

interface ScanCenterProps {
  /** Called when the user asks to inspect a scanned asset on the dashboard. */
  onViewDashboard: (asset: string) => void;
  /** Called whenever a scan completes so the dashboard can refresh itself. */
  onScanCompleted: (asset: string) => void;
  /** Notifies the shell whether a scan is currently in flight. */
  onRunningChange?: (running: boolean) => void;
}

export const ScanCenter: React.FC<ScanCenterProps> = ({
  onViewDashboard,
  onScanCompleted,
  onRunningChange,
}) => {
  const [tooling, setTooling] = useState<ToolingStatus | null>(null);
  const [activeJob, setActiveJob] = useState<ScanJob | null>(null);
  const [history, setHistory] = useState<ScanJobSummary[]>([]);
  const [starting, setStarting] = useState(false);
  const [rescanBusy, setRescanBusy] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pollRef = useRef<number | null>(null);
  const notifiedRef = useRef<string | null>(null);

  // Keep the shell's "scan running" badge in sync with the active job.
  useEffect(() => {
    onRunningChange?.(Boolean(activeJob && !isTerminal(activeJob.status)));
  }, [activeJob, onRunningChange]);

  const refreshHistory = useCallback(async () => {
    try {
      setHistory(await listScans(25));
    } catch {
      /* history is non-critical */
    }
  }, []);

  const stopPolling = useCallback(() => {
    if (pollRef.current !== null) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  /** Poll one scan until it reaches a terminal state. */
  const trackScan = useCallback(
    (scanId: string) => {
      stopPolling();
      const tick = async () => {
        try {
          const job = await getScan(scanId);
          setActiveJob(job);

          if (isTerminal(job.status)) {
            stopPolling();
            refreshHistory();
            if (job.status === 'completed' && notifiedRef.current !== job.scan_id) {
              notifiedRef.current = job.scan_id;
              onScanCompleted(job.repo_name);
            }
          }
        } catch (err: any) {
          stopPolling();
          setError(scanErrorMessage(err, 'Lost connection to the scan while it was running.'));
        }
      };
      void tick();
      pollRef.current = window.setInterval(tick, POLL_INTERVAL_MS);
    },
    [onScanCompleted, refreshHistory, stopPolling]
  );

  // Initial load: tooling status, history, and resume any in-flight scan.
  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        const status = await getTooling();
        if (!cancelled) setTooling(status);
      } catch {
        /* the launcher degrades gracefully without tooling info */
      }

      try {
        const scans = await listScans(25);
        if (cancelled) return;
        setHistory(scans);

        const running = scans.find((scan) => !isTerminal(scan.status));
        if (running) {
          trackScan(running.scan_id);
        } else if (scans.length > 0) {
          const latest = await getScan(scans[0].scan_id);
          if (!cancelled) {
            notifiedRef.current = latest.scan_id;
            setActiveJob(latest);
          }
        }
      } catch (err: any) {
        if (!cancelled) {
          setError(
            scanErrorMessage(err, 'Cannot reach the backend API. Start it on http://localhost:8000.')
          );
        }
      }
    })();

    return () => {
      cancelled = true;
      stopPolling();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleStart = async (repoUrl: string, branch: string, scanners: ScannerKey[]) => {
    setStarting(true);
    setError(null);
    try {
      const job = await startScan({
        repo_url: repoUrl,
        branch: branch || undefined,
        scanners,
      });
      notifiedRef.current = null;
      setActiveJob(job);
      await refreshHistory();
      trackScan(job.scan_id);
    } catch (err: any) {
      setError(scanErrorMessage(err, 'Could not start the scan.'));
    } finally {
      setStarting(false);
    }
  };

  const handleRescan = async () => {
    if (!activeJob) return;
    setRescanBusy(true);
    setError(null);
    try {
      const job = await rerunScan(activeJob.scan_id);
      notifiedRef.current = null;
      setActiveJob(job);
      await refreshHistory();
      trackScan(job.scan_id);
    } catch (err: any) {
      setError(scanErrorMessage(err, 'Could not re-run this scan.'));
    } finally {
      setRescanBusy(false);
    }
  };

  const handleOpen = async (scanId: string) => {
    setError(null);
    try {
      const job = await getScan(scanId);
      setActiveJob(job);
      if (!isTerminal(job.status)) {
        trackScan(scanId);
      } else {
        stopPolling();
        notifiedRef.current = job.scan_id;
      }
    } catch (err: any) {
      setError(scanErrorMessage(err, 'Could not load that scan.'));
    }
  };

  const handleDelete = async (scanId: string) => {
    setDeletingId(scanId);
    setError(null);
    try {
      await deleteScan(scanId, true);
      if (activeJob?.scan_id === scanId) {
        stopPolling();
        setActiveJob(null);
      }
      await refreshHistory();
      onScanCompleted('');
    } catch (err: any) {
      setError(scanErrorMessage(err, 'Could not delete that scan.'));
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <ScanLauncher
        tooling={tooling}
        busy={starting}
        error={error}
        onStart={handleStart}
      />

      {activeJob && (
        <ScanProgress
          job={activeJob}
          onViewDashboard={onViewDashboard}
          onRescan={handleRescan}
          rescanBusy={rescanBusy}
        />
      )}

      <ScanHistory
        scans={history}
        activeScanId={activeJob?.scan_id ?? null}
        onOpen={handleOpen}
        onViewDashboard={onViewDashboard}
        onDelete={handleDelete}
        deletingId={deletingId}
      />
    </div>
  );
};
