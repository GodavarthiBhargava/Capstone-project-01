import { apiClient } from './client';
import {
  FindingResponse,
  PaginatedFindings,
  SummaryResponse,
  StatItem,
  HealthResponse,
  FilterParams,
} from '../types/vulnerability';

export const getHealth = async (): Promise<HealthResponse> => {
  const response = await apiClient.get<HealthResponse>('/api/health');
  return response.data;
};

export const getSummary = async (): Promise<SummaryResponse> => {
  const response = await apiClient.get<SummaryResponse>('/api/summary');
  return response.data;
};

export const getFindings = async (params: FilterParams): Promise<PaginatedFindings> => {
  const queryParams: Record<string, any> = {
    page: params.page,
    page_size: params.page_size,
    sort_by: params.sort_by,
    sort_order: params.sort_order,
  };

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

export const getTopFindings = async (limit: number = 5): Promise<FindingResponse[]> => {
  const response = await apiClient.get<FindingResponse[]>('/api/findings/top', {
    params: { limit },
  });
  return response.data;
};

export const getPriorityStats = async (): Promise<StatItem[]> => {
  const response = await apiClient.get<StatItem[]>('/api/statistics/priority');
  return response.data;
};

export const getScannerStats = async (): Promise<StatItem[]> => {
  const response = await apiClient.get<StatItem[]>('/api/statistics/scanners');
  return response.data;
};

export const getSeverityStats = async (): Promise<StatItem[]> => {
  const response = await apiClient.get<StatItem[]>('/api/statistics/severity');
  return response.data;
};
