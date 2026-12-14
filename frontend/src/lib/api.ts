import type {
  AuthMeResponse,
  BackendErrorBody,
  CreateProjectInput,
  CreateScanResponse,
  PaginatedProjectsResponse,
  PaginatedScansResponse,
  ProjectResponse,
  ScanResponse,
  ScanSbomsResponse,
  ImportSbomResponse,
  AnalyzeScanQualityResponse,
  ScanQualityFindingsResponse,
  VulnerabilityListResponse,
  LicenseListResponse,
  MetadataListResponse,
  EvaluateAssuranceResponse,
  LatestAssuranceResponse,
  AssuranceHistoryResponse,
  AssuranceDecisionDto,
  DashboardOverviewDto,
  SbomDetailDto,
  ComponentNeighborhoodDto,
  SbomComparisonDto,
  AssuranceReportDto,
  AssuranceComparisonDto,
  ValidationErrorDetail,
} from '../types/api';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: readonly ValidationErrorDetail[];
  public readonly requestId: string | null;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: readonly ValidationErrorDetail[],
    requestId: string | null = null,
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }
}

export interface ApiClientOptions {
  readonly baseUrl: string;
  readonly getAccessToken: () => Promise<string | null>;
  readonly refreshAccessToken?: () => Promise<string | null>;
  readonly onAuthFailure?: (error: ApiClientError) => void;
  readonly fetchFn?: typeof fetch;
}

export interface ApiClient {
  getMe(signal?: AbortSignal): Promise<AuthMeResponse>;
  listProjects(
    params?: { readonly page?: number; readonly limit?: number },
    signal?: AbortSignal,
  ): Promise<PaginatedProjectsResponse>;
  createProject(input: CreateProjectInput, signal?: AbortSignal): Promise<ProjectResponse>;
  getProject(id: string, signal?: AbortSignal): Promise<ProjectResponse>;
  deleteProject(id: string, signal?: AbortSignal): Promise<void>;
  createScan(
    projectId: string,
    input?: { readonly ref?: string },
    idempotencyKey?: string,
    signal?: AbortSignal,
  ): Promise<CreateScanResponse>;
  listProjectScans(
    projectId: string,
    params?: { readonly page?: number; readonly limit?: number; readonly status?: string },
    signal?: AbortSignal,
  ): Promise<PaginatedScansResponse>;
  getScan(scanId: string, signal?: AbortSignal): Promise<ScanResponse>;
  dispatchScan?(
    scanId: string,
    signal?: AbortSignal,
  ): Promise<{ readonly scanId: string; readonly jobStatus: string }>;
  reconcileScan?(
    scanId: string,
    signal?: AbortSignal,
  ): Promise<{ readonly scanId: string; readonly jobStatus: string }>;
  getDashboardOverview?(signal?: AbortSignal): Promise<DashboardOverviewDto>;
  listScanSboms?(scanId: string, signal?: AbortSignal): Promise<ScanSbomsResponse>;
  getSbomDetail?(
    sbomId: string,
    params?: {
      readonly page?: number;
      readonly limit?: number;
      readonly edgesPage?: number;
      readonly edgesLimit?: number;
      readonly search?: string;
      readonly scope?: 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN';
    },
    signal?: AbortSignal,
  ): Promise<SbomDetailDto>;
  getComponentNeighborhood?(
    sbomId: string,
    componentId: string,
    signal?: AbortSignal,
  ): Promise<ComponentNeighborhoodDto>;
  compareSboms?(
    leftSbomId: string,
    rightSbomId: string,
    params?: { readonly page?: number; readonly limit?: number },
    signal?: AbortSignal,
  ): Promise<SbomComparisonDto>;
  ingestGeneratedSboms?(scanId: string, signal?: AbortSignal): Promise<ScanSbomsResponse>;
  importSbom?(scanId: string, file: File, signal?: AbortSignal): Promise<ImportSbomResponse>;
  analyzeScanQuality?(scanId: string, signal?: AbortSignal): Promise<AnalyzeScanQualityResponse>;
  listScanQualityFindings?(
    scanId: string,
    params?: {
      readonly page?: number;
      readonly limit?: number;
      readonly dimension?: string;
      readonly severity?: string;
    },
    signal?: AbortSignal,
  ): Promise<ScanQualityFindingsResponse>;
  analyzeVulnerabilities?(scanId: string, signal?: AbortSignal): Promise<{ status: string }>;
  listVulnerabilities?(
    scanId: string,
    params?: {
      readonly page?: number;
      readonly limit?: number;
      readonly severity?: string;
      readonly dependencyContext?: string;
      readonly sbomArtifactId?: string;
      readonly search?: string;
      readonly matchedOnly?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<VulnerabilityListResponse>;
  analyzeLicenses?(scanId: string, signal?: AbortSignal): Promise<{ status: string }>;
  listLicenses?(
    scanId: string,
    params?: {
      readonly page?: number;
      readonly limit?: number;
      readonly status?: string;
      readonly sbomArtifactId?: string;
    },
    signal?: AbortSignal,
  ): Promise<LicenseListResponse>;
  analyzeMetadata?(scanId: string, signal?: AbortSignal): Promise<{ status: string }>;
  listMetadata?(
    scanId: string,
    params?: {
      readonly page?: number;
      readonly limit?: number;
      readonly severity?: string;
      readonly code?: string;
    },
    signal?: AbortSignal,
  ): Promise<MetadataListResponse>;
  evaluateAssurance?(
    scanId: string,
    options?: { readonly forceReevaluate?: boolean },
    signal?: AbortSignal,
  ): Promise<EvaluateAssuranceResponse>;
  getLatestAssurance?(scanId: string, signal?: AbortSignal): Promise<LatestAssuranceResponse>;
  listAssuranceHistory?(
    scanId: string,
    params?: { readonly page?: number; readonly limit?: number },
    signal?: AbortSignal,
  ): Promise<AssuranceHistoryResponse>;
  getAssuranceDecision?(
    scanId: string,
    decisionId: string,
    signal?: AbortSignal,
  ): Promise<{ readonly decision: AssuranceDecisionDto }>;
  getAssuranceReport?(
    scanId: string,
    decisionId: string,
    signal?: AbortSignal,
  ): Promise<AssuranceReportDto>;
  compareAssuranceDecisions?(
    leftDecisionId: string,
    rightDecisionId: string,
    signal?: AbortSignal,
  ): Promise<AssuranceComparisonDto>;
  setOnAuthFailure?(handler: ((error: ApiClientError) => void) | undefined): void;
}

const isAbortError = (err: unknown): boolean => err instanceof Error && err.name === 'AbortError';

function isJsonContentType(response: Response): boolean {
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  return contentType.includes('application/json') || contentType.includes('+json');
}

function sanitizeServerMessage(status: number, code: string, message: string): string {
  if (status >= 500 && code === 'INTERNAL_SERVER_ERROR') {
    return 'An unexpected server error occurred. Please try again.';
  }
  return message;
}

function isBackendErrorBody(value: unknown): value is BackendErrorBody {
  if (typeof value !== 'object' || value === null || !('error' in value)) {
    return false;
  }
  const errObj = (value as { error?: unknown }).error;
  return (
    typeof errObj === 'object' &&
    errObj !== null &&
    typeof (errObj as { code?: unknown }).code === 'string' &&
    typeof (errObj as { message?: unknown }).message === 'string'
  );
}

async function parseErrorResponse(response: Response): Promise<ApiClientError> {
  if (isJsonContentType(response)) {
    try {
      const body: unknown = await response.json();
      if (isBackendErrorBody(body)) {
        const { code, message, details, requestId } = body.error;
        return new ApiClientError(
          response.status,
          code,
          sanitizeServerMessage(response.status, code, message),
          details,
          requestId ?? null,
        );
      }
    } catch {
      // Fall through to generic sanitized HTTP error
    }
  }

  return new ApiClientError(
    response.status,
    response.status >= 500 ? 'INTERNAL_SERVER_ERROR' : 'HTTP_ERROR',
    response.status >= 500
      ? 'An unexpected server error occurred. Please try again.'
      : `Request failed with status ${response.status}.`,
  );
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? fetch;
  let inFlightRefresh: Promise<string | null> | null = null;
  let onAuthFailureHandler = options.onAuthFailure;

  async function getCoordinatedRefreshToken(): Promise<string | null> {
    if (!options.refreshAccessToken) {
      return null;
    }
    if (!inFlightRefresh) {
      inFlightRefresh = options.refreshAccessToken().finally(() => {
        inFlightRefresh = null;
      });
    }
    return inFlightRefresh;
  }

  async function request<T>(
    path: string,
    init: {
      method: string;
      body?: unknown;
      headers?: Record<string, string>;
      signal?: AbortSignal;
    },
    tokenOverride?: string,
    hasRetried = false,
  ): Promise<T> {
    const token = tokenOverride ?? (await options.getAccessToken());
    if (!token) {
      const err = new ApiClientError(401, 'MISSING_TOKEN', 'Authentication is required.');
      onAuthFailureHandler?.(err);
      throw err;
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      Authorization: `Bearer ${token}`,
      ...init.headers,
    };

    const requestInit: RequestInit = {
      method: init.method,
      headers,
      signal: init.signal,
    };

    if (init.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      requestInit.body = JSON.stringify(init.body);
    }

    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, requestInit);
    } catch (err) {
      if (isAbortError(err)) {
        throw err;
      }
      throw new ApiClientError(0, 'NETWORK_ERROR', 'Unable to reach SupplyGuard API.');
    }

    if (!response.ok) {
      const apiErr = await parseErrorResponse(response);

      if (apiErr.status === 401) {
        if (apiErr.code === 'TOKEN_EXPIRED' && !hasRetried && options.refreshAccessToken) {
          const refreshedToken = await getCoordinatedRefreshToken();
          if (refreshedToken) {
            return request<T>(path, init, refreshedToken, true);
          }
        }

        onAuthFailureHandler?.(apiErr);
      }

      throw apiErr;
    }

    if (response.status === 204) {
      return undefined as T;
    }

    if (!isJsonContentType(response)) {
      throw new ApiClientError(
        response.status,
        'INVALID_RESPONSE',
        'Received an unexpected response format from the server.',
      );
    }

    try {
      return (await response.json()) as T;
    } catch {
      throw new ApiClientError(
        response.status,
        'INVALID_RESPONSE',
        'Received malformed JSON from the server.',
      );
    }
  }

  return {
    getMe(signal) {
      return request<AuthMeResponse>('/auth/me', { method: 'GET', signal });
    },
    listProjects(params, signal) {
      const query = new URLSearchParams();
      if (params?.page !== undefined) {
        query.set('page', String(params.page));
      }
      if (params?.limit !== undefined) {
        query.set('limit', String(params.limit));
      }
      const qs = query.toString();
      return request<PaginatedProjectsResponse>(`/projects${qs ? `?${qs}` : ''}`, {
        method: 'GET',
        signal,
      });
    },
    createProject(input, signal) {
      return request<ProjectResponse>('/projects', {
        method: 'POST',
        body: input,
        signal,
      });
    },
    getProject(id, signal) {
      return request<ProjectResponse>(`/projects/${encodeURIComponent(id)}`, {
        method: 'GET',
        signal,
      });
    },
    deleteProject(id, signal) {
      return request<void>(`/projects/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        signal,
      });
    },
    createScan(projectId, input = {}, idempotencyKey, signal) {
      return request<CreateScanResponse>(`/projects/${encodeURIComponent(projectId)}/scans`, {
        method: 'POST',
        body: input,
        headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
        signal,
      });
    },
    listProjectScans(projectId, params, signal) {
      const query = new URLSearchParams();
      if (params?.page !== undefined) {
        query.set('page', String(params.page));
      }
      if (params?.limit !== undefined) {
        query.set('limit', String(params.limit));
      }
      if (params?.status) {
        query.set('status', params.status);
      }
      const qs = query.toString();
      return request<PaginatedScansResponse>(
        `/projects/${encodeURIComponent(projectId)}/scans${qs ? `?${qs}` : ''}`,
        {
          method: 'GET',
          signal,
        },
      );
    },
    getScan(scanId, signal) {
      return request<ScanResponse>(`/scans/${encodeURIComponent(scanId)}`, {
        method: 'GET',
        signal,
      });
    },
    dispatchScan(scanId, signal) {
      return request<{ readonly scanId: string; readonly jobStatus: string }>(
        `/scans/${encodeURIComponent(scanId)}/dispatch`,
        { method: 'POST', signal },
      );
    },
    reconcileScan(scanId, signal) {
      return request<{ readonly scanId: string; readonly jobStatus: string }>(
        `/scans/${encodeURIComponent(scanId)}/reconcile`,
        { method: 'POST', signal },
      );
    },
    getDashboardOverview(signal) {
      return request<DashboardOverviewDto>('/dashboard/overview', {
        method: 'GET',
        signal,
      });
    },
    listScanSboms(scanId, signal) {
      return request<ScanSbomsResponse>(`/scans/${encodeURIComponent(scanId)}/sboms`, {
        method: 'GET',
        signal,
      });
    },
    getSbomDetail(sbomId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      if (params?.edgesPage) qs.set('edgesPage', String(params.edgesPage));
      if (params?.edgesLimit) qs.set('edgesLimit', String(params.edgesLimit));
      if (params?.search) qs.set('search', params.search);
      if (params?.scope) qs.set('scope', params.scope);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<SbomDetailDto>(`/sboms/${encodeURIComponent(sbomId)}${suffix}`, {
        method: 'GET',
        signal,
      });
    },
    getComponentNeighborhood(sbomId, componentId, signal) {
      return request<ComponentNeighborhoodDto>(
        `/sboms/${encodeURIComponent(sbomId)}/components/${encodeURIComponent(componentId)}/neighborhood`,
        { method: 'GET', signal },
      );
    },
    compareSboms(leftSbomId, rightSbomId, params, signal) {
      const qs = new URLSearchParams();
      qs.set('leftSbomId', leftSbomId);
      qs.set('rightSbomId', rightSbomId);
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      return request<SbomComparisonDto>(`/sboms/compare?${qs.toString()}`, {
        method: 'GET',
        signal,
      });
    },
    ingestGeneratedSboms(scanId, signal) {
      return request<ScanSbomsResponse>(
        `/scans/${encodeURIComponent(scanId)}/sboms/ingest-generated`,
        {
          method: 'POST',
          signal,
        },
      );
    },
    async importSbom(scanId, file, signal) {
      const formData = new FormData();
      formData.append('file', file);
      const token = await options.getAccessToken();
      const headers: Record<string, string> = {};
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
      const res = await fetch(`${baseUrl}/scans/${encodeURIComponent(scanId)}/sboms/import`, {
        method: 'POST',
        headers,
        body: formData,
        signal,
      });
      if (res.status === 401) {
        onAuthFailureHandler?.(
          new ApiClientError(401, 'UNAUTHORIZED', 'Authentication is required.'),
        );
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as {
          error?: { code?: string; message?: string };
        } | null;
        throw new Error(body?.error?.message ?? `SBOM import failed (${res.status})`);
      }
      return (await res.json()) as ImportSbomResponse;
    },
    analyzeScanQuality(scanId, signal) {
      return request<AnalyzeScanQualityResponse>(
        `/scans/${encodeURIComponent(scanId)}/quality/analyze`,
        {
          method: 'POST',
          signal,
        },
      );
    },
    listScanQualityFindings(scanId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      if (params?.dimension) qs.set('dimension', params.dimension);
      if (params?.severity) qs.set('severity', params.severity);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<ScanQualityFindingsResponse>(
        `/scans/${encodeURIComponent(scanId)}/quality/findings${suffix}`,
        {
          method: 'GET',
          signal,
        },
      );
    },
    analyzeVulnerabilities(scanId, signal) {
      return request<{ status: string }>(
        `/scans/${encodeURIComponent(scanId)}/analyze-vulnerabilities`,
        { method: 'POST', signal },
      );
    },
    listVulnerabilities(scanId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      if (params?.severity) qs.set('severity', params.severity);
      if (params?.dependencyContext) qs.set('dependencyContext', params.dependencyContext);
      if (params?.sbomArtifactId) qs.set('sbomArtifactId', params.sbomArtifactId);
      if (params?.search) qs.set('search', params.search);
      if (params?.matchedOnly !== undefined) qs.set('matchedOnly', String(params.matchedOnly));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<VulnerabilityListResponse>(
        `/scans/${encodeURIComponent(scanId)}/vulnerabilities${suffix}`,
        { method: 'GET', signal },
      );
    },
    analyzeLicenses(scanId, signal) {
      return request<{ status: string }>(`/scans/${encodeURIComponent(scanId)}/analyze-licenses`, {
        method: 'POST',
        signal,
      });
    },
    listLicenses(scanId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      if (params?.status) qs.set('status', params.status);
      if (params?.sbomArtifactId) qs.set('sbomArtifactId', params.sbomArtifactId);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<LicenseListResponse>(
        `/scans/${encodeURIComponent(scanId)}/licenses${suffix}`,
        { method: 'GET', signal },
      );
    },
    analyzeMetadata(scanId, signal) {
      return request<{ status: string }>(`/scans/${encodeURIComponent(scanId)}/analyze-metadata`, {
        method: 'POST',
        signal,
      });
    },
    listMetadata(scanId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      if (params?.severity) qs.set('severity', params.severity);
      if (params?.code) qs.set('code', params.code);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<MetadataListResponse>(
        `/scans/${encodeURIComponent(scanId)}/metadata${suffix}`,
        { method: 'GET', signal },
      );
    },
    evaluateAssurance(scanId, options, signal) {
      return request<EvaluateAssuranceResponse>(
        `/scans/${encodeURIComponent(scanId)}/assurance/evaluate`,
        {
          method: 'POST',
          body:
            options?.forceReevaluate !== undefined
              ? { forceReevaluate: options.forceReevaluate }
              : undefined,
          signal,
        },
      );
    },
    getLatestAssurance(scanId, signal) {
      return request<LatestAssuranceResponse>(
        `/scans/${encodeURIComponent(scanId)}/assurance/latest`,
        { method: 'GET', signal },
      );
    },
    listAssuranceHistory(scanId, params, signal) {
      const qs = new URLSearchParams();
      if (params?.page) qs.set('page', String(params.page));
      if (params?.limit) qs.set('limit', String(params.limit));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return request<AssuranceHistoryResponse>(
        `/scans/${encodeURIComponent(scanId)}/assurance/history${suffix}`,
        { method: 'GET', signal },
      );
    },
    getAssuranceDecision(scanId, decisionId, signal) {
      return request<{ readonly decision: AssuranceDecisionDto }>(
        `/scans/${encodeURIComponent(scanId)}/assurance/${encodeURIComponent(decisionId)}`,
        { method: 'GET', signal },
      );
    },
    getAssuranceReport(scanId, decisionId, signal) {
      return request<AssuranceReportDto>(
        `/scans/${encodeURIComponent(scanId)}/assurance/${encodeURIComponent(decisionId)}/report`,
        { method: 'GET', signal },
      );
    },
    compareAssuranceDecisions(leftDecisionId, rightDecisionId, signal) {
      const qs = new URLSearchParams();
      qs.set('leftDecisionId', leftDecisionId);
      qs.set('rightDecisionId', rightDecisionId);
      return request<AssuranceComparisonDto>(`/assurance/compare?${qs.toString()}`, {
        method: 'GET',
        signal,
      });
    },
    setOnAuthFailure(handler) {
      onAuthFailureHandler = handler;
    },
  };
}
