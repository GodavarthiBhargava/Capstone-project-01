import { apiClient } from './client';
import {
  FindingResponse,
  PaginatedFindings,
  SummaryResponse,
  StatItem,
  HealthResponse,
  FilterParams,
  AssetItem,
  AssetBreakdown,
} from '../types/vulnerability';

export const getHealth = async (): Promise<HealthResponse> => {
  const response = await apiClient.get<HealthResponse>('/api/health');
  return response.data;
};

export const getSummary = async (asset?: string): Promise<SummaryResponse> => {
  const params: Record<string, any> = {};
  if (asset && asset !== 'ALL') {
    params.asset = asset;
  }
  const response = await apiClient.get<SummaryResponse>('/api/summary', { params });
  return response.data;
};

export const getFindings = async (params: FilterParams): Promise<PaginatedFindings> => {
  const queryParams: Record<string, any> = {
    page: params.page,
    page_size: params.page_size,
    sort_by: params.sort_by,
    sort_order: params.sort_order,
  };

  if (params.asset && params.asset !== 'ALL') {
    queryParams.asset = params.asset;
  }
  if (params.priority && params.priority !== 'ALL') {
    queryParams.priority = params.priority;
  }
  if (params.severity && params.severity !== 'ALL') {
    queryParams.severity = params.severity;
  }
  if (params.scanner && params.scanner !== 'ALL') {
    queryParams.scanner = params.scanner;
  }
  if (params.search && params.search.trim()) {
    queryParams.search = params.search.trim();
  }

  const response = await apiClient.get<PaginatedFindings>('/api/findings', {
    params: queryParams,
  });
  return response.data;
};

export const getFindingById = async (id: string): Promise<FindingResponse> => {
  const response = await apiClient.get<FindingResponse>(`/api/findings/${id}`);
  return response.data;
};

export const getTopFindings = async (limit: number = 5, asset?: string): Promise<FindingResponse[]> => {
  const params: Record<string, any> = { limit };
  if (asset && asset !== 'ALL') {
    params.asset = asset;
  }
  const response = await apiClient.get<FindingResponse[]>('/api/findings/top', { params });
  return response.data;
};

export const getPriorityStats = async (asset?: string): Promise<StatItem[]> => {
  const params: Record<string, any> = {};
  if (asset && asset !== 'ALL') {
    params.asset = asset;
  }
  const response = await apiClient.get<StatItem[]>('/api/statistics/priority', { params });
  return response.data;
};

export const getScannerStats = async (asset?: string): Promise<StatItem[]> => {
  const params: Record<string, any> = {};
  if (asset && asset !== 'ALL') {
    params.asset = asset;
  }
  const response = await apiClient.get<StatItem[]>('/api/statistics/scanners', { params });
  return response.data;
};

export const getSeverityStats = async (asset?: string): Promise<StatItem[]> => {
  const params: Record<string, any> = {};
  if (asset && asset !== 'ALL') {
    params.asset = asset;
  }
  const response = await apiClient.get<StatItem[]>('/api/statistics/severity', { params });
  return response.data;
};

/** One risk rollup per scanned project, for the dashboard target selector. */
export const getAssetBreakdown = async (): Promise<AssetBreakdown[]> => {
  const response = await apiClient.get<AssetBreakdown[]>('/api/assets/breakdown');
  return response.data;
};

export const getAssets = async (): Promise<AssetItem[]> => {
  const response = await apiClient.get<AssetItem[]>('/api/assets');
  return response.data;
};

