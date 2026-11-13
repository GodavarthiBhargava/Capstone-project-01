/** TypeScript interfaces for the automated repository scan engine. */

export type ScanStatus =
  | 'queued'
  | 'cloning'
  | 'scanning'
  | 'normalizing'
  | 'scoring'
  | 'ingesting'
  | 'completed'
  | 'failed';

export type ScannerState =
  | 'pending'
  | 'running'
  | 'completed'
  | 'skipped'
  | 'failed'
  | 'unavailable'
  | 'disabled';

export type ScannerKey = 'semgrep' | 'npm-audit' | 'trivy' | 'trufflehog';

export const SCANNER_KEYS: ScannerKey[] = ['semgrep', 'npm-audit', 'trivy', 'trufflehog'];

export interface ScannerStatus {
  name: string;
  label: string;
  status: ScannerState;
  mode: 'native' | 'docker' | 'none';
  findings: number;
  duration: number;
  message: string;
  output_file?: string | null;
}

export interface ScanLogEntry {
  ts: string;
  level: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

export interface ScanJob {
  scan_id: string;
  repo_url: string;
  repo_name: string;
  branch: string | null;
  commit_sha: string | null;

  status: ScanStatus;
  stage: string;
  progress: number;
  error: string | null;

  scanners: Record<string, ScannerStatus>;
  logs: ScanLogEntry[];

  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  average_risk_score: number;
  duplicates_merged: number;

  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanJobSummary {
  scan_id: string;
  repo_url: string;
  repo_name: string;
  branch: string | null;
  status: ScanStatus;
  stage: string;
  progress: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  average_risk_score: number;
  error: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface ToolingStatus {
  docker_available: boolean;
  scanners: Record<
    string,
    {
      label: string;
      available: boolean;
      mode: 'native' | 'docker' | 'none';
    }
  >;
}

export interface ScanCreateRequest {
  repo_url: string;
  branch?: string;
  scanners?: string[];
}

/** Ordered pipeline stages rendered in the live progress tracker. */
export const PIPELINE_STAGES: Array<{ key: ScanStatus; label: string; description: string }> = [
  { key: 'cloning', label: 'Clone', description: 'Fetching the repository source' },
  { key: 'scanning', label: 'Scan', description: 'Semgrep, npm audit, Trivy, TruffleHog' },
  { key: 'normalizing', label: 'Normalize', description: 'Unified schema, dedupe & enrichment' },
  { key: 'scoring', label: 'AI Score', description: 'Random Forest risk prioritization' },
  { key: 'ingesting', label: 'Publish', description: 'Persist findings to the dashboard' },
];

export const STAGE_ORDER: ScanStatus[] = [
  'queued',
  'cloning',
  'scanning',
  'normalizing',
  'scoring',
  'ingesting',
  'completed',
];

export const isTerminal = (status: ScanStatus): boolean =>
  status === 'completed' || status === 'failed';
