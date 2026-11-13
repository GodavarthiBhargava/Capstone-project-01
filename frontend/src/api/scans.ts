import { apiClient } from './client';
import {
  ScanCreateRequest,
  ScanJob,
  ScanJobSummary,
  ToolingStatus,
} from '../types/scan';

/** Launch an automated clone + scan + score pipeline run. */
export const startScan = async (payload: ScanCreateRequest): Promise<ScanJob> => {
  const response = await apiClient.post<ScanJob>('/api/scans', payload, {
    // Cloning validation happens synchronously on the server.
    timeout: 60000,
  });
  return response.data;
};

/** Poll a single scan job for live stage, progress and log updates. */
export const getScan = async (scanId: string): Promise<ScanJob> => {
  const response = await apiClient.get<ScanJob>(`/api/scans/${scanId}`);
  return response.data;
};

/** Scan history, newest first. */
export const listScans = async (limit = 25): Promise<ScanJobSummary[]> => {
  const response = await apiClient.get<ScanJobSummary[]>('/api/scans', {
    params: { limit },
  });
  return response.data;
};

/** Which scanners the backend host can actually execute. */
export const getTooling = async (): Promise<ToolingStatus> => {
  const response = await apiClient.get<ToolingStatus>('/api/scans/tooling', {
    timeout: 45000,
  });
  return response.data;
};

/** Re-run a previous scan against the same repository and branch. */
export const rerunScan = async (scanId: string): Promise<ScanJob> => {
  const response = await apiClient.post<ScanJob>(`/api/scans/${scanId}/rerun`, {}, {
    timeout: 60000,
  });
  return response.data;
};

/** Delete a scan, its workspace, and optionally its findings. */
export const deleteScan = async (scanId: string, dropFindings = true): Promise<void> => {
  await apiClient.delete(`/api/scans/${scanId}`, {
    params: { drop_findings: dropFindings },
  });
};

/** Extract a readable message from an axios error raised by the scan API. */
export const scanErrorMessage = (err: any, fallback: string): string => {
  const detail = err?.response?.data?.detail;
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (Array.isArray(detail) && detail.length) {
    const first = detail[0];
    if (typeof first?.msg === 'string') return first.msg;
  }
  if (err?.code === 'ECONNABORTED') return 'The request to the backend timed out.';
  if (err?.message === 'Network Error') {
    return 'Cannot reach the backend API. Make sure it is running on http://localhost:8000.';
  }
  return fallback;
};
