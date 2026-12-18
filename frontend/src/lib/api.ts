/**
 * Typed client for the TECXE-Defender backend API.
 *
 * - Base URL comes from NEXT_PUBLIC_API_URL (default http://127.0.0.1:8000).
 * - The access token is kept in localStorage under TOKEN_STORAGE_KEY and is
 *   attached as a Bearer header on every authenticated request.
 * - The backend error envelope is parsed into an ApiError instance.
 * - A 401 on an authenticated request clears the token and sends the operator
 *   back to /login.
 *
 * NOTE: localStorage is readable by any script running in this origin. This is
 * a documented limitation until httpOnly cookie sessions are introduced.
 */

import type {
  Alert,
  AlertPatchInput,
  AlertQuery,
  AiAnalysis,
  AuditLog,
  Endpoint,
  EndpointEventQuery,
  EnrollmentToken,
  EnrollmentTokenCreateInput,
  EnrollmentTokenCreated,
  EventQuery,
  EventRecord,
  Incident,
  IncidentCreateInput,
  IncidentDetail,
  IncidentNote,
  IncidentPatchInput,
  IncidentQuery,
  IncidentTimeline,
  LoginResponse,
  Overview,
  ReadinessResponse,
  Report,
  ReportCreateInput,
  ReportSummary,
  ResponseAction,
  ResponseActionCreateInput,
  ResponseActionQuery,
  ResponseActionType,
  ResponseDecisionInput,
  ResponsePolicy,
  ResponsePolicyPatchInput,
  User,
  UserCreateInput,
  UserPatchInput,
} from "./types";

export const API_BASE_URL: string =
  process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export const TOKEN_STORAGE_KEY = "tecxe_access_token";

const API_PREFIX = "/api/v1";

type QueryValue = string | number | boolean | undefined | null;

interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  query?: Record<string, QueryValue>;
  /** Set to false for unauthenticated endpoints (login, health). */
  auth?: boolean;
  signal?: AbortSignal;
}

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId: string | null;
  readonly details: unknown;

  constructor(params: {
    message: string;
    code: string;
    status: number;
    requestId: string | null;
    details?: unknown;
  }) {
    super(params.message);
    this.name = "ApiError";
    this.code = params.code;
    this.status = params.status;
    this.requestId = params.requestId;
    this.details = params.details;
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError;
}

/* -------------------------------------------------------------------------- */
/* Token storage                                                              */
/* -------------------------------------------------------------------------- */

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch {
    // Storage may be unavailable (private mode / quota). Auth state stays
    // in memory for the session; the next request simply refreshes it.
  }
}

export function clearToken(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Nothing to do.
  }
}

function redirectToLogin(): void {
  if (typeof window === "undefined") return;
  if (window.location.pathname === "/login") return;
  window.location.assign("/login");
}

/* -------------------------------------------------------------------------- */
/* Request plumbing                                                           */
/* -------------------------------------------------------------------------- */

function buildUrl(path: string, query?: Record<string, QueryValue>): string {
  const url = new URL(`${API_BASE_URL}${path}`);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === "") continue;
      url.searchParams.set(key, String(value));
    }
  }
  return url.toString();
}

interface ErrorEnvelope {
  error?: {
    code?: unknown;
    message?: unknown;
    request_id?: unknown;
    details?: unknown;
  };
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function parseErrorEnvelope(payload: unknown): {
  code: string;
  message: string;
  requestId: string | null;
  details: unknown;
} {
  const envelope = (payload ?? {}) as ErrorEnvelope;
  const error = envelope.error;
  const code = typeof error?.code === "string" ? error.code : "unknown_error";
  const message =
    typeof error?.message === "string"
      ? error.message
      : "The request failed and the server did not return a readable error.";
  const requestId =
    typeof error?.request_id === "string" ? error.request_id : null;
  return { code, message, requestId, details: error?.details };
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, query, auth = true, signal } = options;

  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  if (auth) {
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;
  try {
    response = await fetch(buildUrl(path, query), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      cache: "no-store",
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error;
    }
    throw new ApiError({
      code: "network_error",
      message: `Cannot reach the TECXE-Defender API at ${API_BASE_URL}. Check that the backend is running and that NEXT_PUBLIC_API_URL is correct.`,
      status: 0,
      requestId: null,
    });
  }

  const requestIdHeader = response.headers.get("X-Request-ID");

  if (!response.ok) {
    const payload = await readJson(response);
    const parsed = parseErrorEnvelope(payload);
    const requestId = parsed.requestId ?? requestIdHeader;

    if (response.status === 401 && auth) {
      clearToken();
      redirectToLogin();
    }

    throw new ApiError({
      code: parsed.code,
      message: parsed.message,
      status: response.status,
      requestId,
      details: parsed.details,
    });
  }

  if (response.status === 204) return undefined as T;

  const payload = await readJson(response);
  return payload as T;
}

/* -------------------------------------------------------------------------- */
/* Auth                                                                       */
/* -------------------------------------------------------------------------- */

export function login(
  email: string,
  password: string,
  mfaCode?: string,
): Promise<LoginResponse> {
  return request<LoginResponse>(`${API_PREFIX}/auth/login`, {
    method: "POST",
    body: mfaCode ? { email, password, mfa_code: mfaCode } : { email, password },
    auth: false,
  });
}

export function getCurrentUser(signal?: AbortSignal): Promise<User> {
  return request<User>(`${API_PREFIX}/auth/me`, { signal });
}

/* -------------------------------------------------------------------------- */
/* Overview                                                                   */
/* -------------------------------------------------------------------------- */

export function getOverview(signal?: AbortSignal): Promise<Overview> {
  return request<Overview>(`${API_PREFIX}/overview`, { signal });
}

/* -------------------------------------------------------------------------- */
/* Endpoints                                                                  */
/* -------------------------------------------------------------------------- */

export function listEndpoints(signal?: AbortSignal): Promise<Endpoint[]> {
  return request<Endpoint[]>(`${API_PREFIX}/endpoints`, { signal });
}

export function getEndpoint(id: string, signal?: AbortSignal): Promise<Endpoint> {
  return request<Endpoint>(`${API_PREFIX}/endpoints/${encodeURIComponent(id)}`, {
    signal,
  });
}

export function revokeEndpoint(id: string): Promise<Endpoint> {
  return request<Endpoint>(
    `${API_PREFIX}/endpoints/${encodeURIComponent(id)}/revoke`,
    { method: "POST" },
  );
}

export function getEndpointEvents(
  id: string,
  params: EndpointEventQuery = {},
  signal?: AbortSignal,
): Promise<EventRecord[]> {
  return request<EventRecord[]>(
    `${API_PREFIX}/endpoints/${encodeURIComponent(id)}/events`,
    {
      query: { limit: params.limit, category: params.category },
      signal,
    },
  );
}

/* -------------------------------------------------------------------------- */
/* Events                                                                     */
/* -------------------------------------------------------------------------- */

export function listEvents(
  params: EventQuery = {},
  signal?: AbortSignal,
): Promise<EventRecord[]> {
  return request<EventRecord[]>(`${API_PREFIX}/events`, {
    query: {
      limit: params.limit,
      endpoint_id: params.endpoint_id,
      category: params.category,
      event_type: params.event_type,
    },
    signal,
  });
}

/* -------------------------------------------------------------------------- */
/* Enrollment tokens (admin)                                                  */
/* -------------------------------------------------------------------------- */

export function listEnrollmentTokens(
  signal?: AbortSignal,
): Promise<EnrollmentToken[]> {
  return request<EnrollmentToken[]>(`${API_PREFIX}/enrollment-tokens`, { signal });
}

export function createEnrollmentToken(
  input: EnrollmentTokenCreateInput,
): Promise<EnrollmentTokenCreated> {
  return request<EnrollmentTokenCreated>(`${API_PREFIX}/enrollment-tokens`, {
    method: "POST",
    body: input,
  });
}

export function revokeEnrollmentToken(id: string): Promise<EnrollmentToken> {
  return request<EnrollmentToken>(
    `${API_PREFIX}/enrollment-tokens/${encodeURIComponent(id)}`,
    { method: "DELETE" },
  );
}

/* -------------------------------------------------------------------------- */
/* Users (admin)                                                              */
/* -------------------------------------------------------------------------- */

export function listUsers(signal?: AbortSignal): Promise<User[]> {
  return request<User[]>(`${API_PREFIX}/users`, { signal });
}

export function createUser(input: UserCreateInput): Promise<User> {
  return request<User>(`${API_PREFIX}/users`, { method: "POST", body: input });
}

export function updateUser(id: string, patch: UserPatchInput): Promise<User> {
  return request<User>(`${API_PREFIX}/users/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: patch,
  });
}

/* -------------------------------------------------------------------------- */
/* Audit logs (admin)                                                         */
/* -------------------------------------------------------------------------- */

export function listAuditLogs(
  limit = 100,
  signal?: AbortSignal,
): Promise<AuditLog[]> {
  return request<AuditLog[]>(`${API_PREFIX}/audit-logs`, {
    query: { limit },
    signal,
  });
}

/* -------------------------------------------------------------------------- */
/* Alerts and deterministic detections                                        */
/* -------------------------------------------------------------------------- */

export function listAlerts(
  params: AlertQuery = {},
  signal?: AbortSignal,
): Promise<Alert[]> {
  return request<Alert[]>(`${API_PREFIX}/alerts`, {
    query: { status: params.status, severity: params.severity, limit: params.limit },
    signal,
  });
}

export function getAlert(id: string, signal?: AbortSignal): Promise<Alert> {
  return request<Alert>(`${API_PREFIX}/alerts/${encodeURIComponent(id)}`, { signal });
}

export function updateAlert(id: string, patch: AlertPatchInput): Promise<Alert> {
  return request<Alert>(`${API_PREFIX}/alerts/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: patch,
  });
}

export function analyzeAlert(id: string): Promise<AiAnalysis> {
  return request<AiAnalysis>(`${API_PREFIX}/alerts/${encodeURIComponent(id)}/analyze`, {
    method: "POST",
  });
}

/* -------------------------------------------------------------------------- */
/* Incidents, investigation and reports                                       */
/* -------------------------------------------------------------------------- */

export function listIncidents(
  params: IncidentQuery = {},
  signal?: AbortSignal,
): Promise<Incident[]> {
  return request<Incident[]>(`${API_PREFIX}/incidents`, {
    query: { status: params.status, limit: params.limit },
    signal,
  });
}

export function createIncident(input: IncidentCreateInput): Promise<IncidentDetail> {
  return request<IncidentDetail>(`${API_PREFIX}/incidents`, { method: "POST", body: input });
}

export function getIncident(id: string, signal?: AbortSignal): Promise<IncidentDetail> {
  return request<IncidentDetail>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}`, { signal });
}

export function updateIncident(id: string, patch: IncidentPatchInput): Promise<IncidentDetail> {
  return request<IncidentDetail>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: patch,
  });
}

export function addIncidentNote(id: string, content: string): Promise<IncidentNote> {
  return request<IncidentNote>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}/notes`, {
    method: "POST",
    body: { content },
  });
}

export function unlinkIncidentAlert(
  incidentId: string,
  alertId: string,
): Promise<IncidentDetail> {
  return request<IncidentDetail>(
    `${API_PREFIX}/incidents/${encodeURIComponent(incidentId)}/alerts/${encodeURIComponent(alertId)}`,
    { method: "DELETE" },
  );
}

export function getIncidentTimeline(id: string, signal?: AbortSignal): Promise<IncidentTimeline> {
  return request<IncidentTimeline>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}/timeline`, { signal });
}

export function analyzeIncident(id: string): Promise<AiAnalysis> {
  return request<AiAnalysis>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}/analyze`, {
    method: "POST",
  });
}

export function createIncidentReport(id: string, input: ReportCreateInput = {}): Promise<Report> {
  return request<Report>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}/reports`, {
    method: "POST",
    body: input,
  });
}

export function listIncidentReports(id: string, signal?: AbortSignal): Promise<ReportSummary[]> {
  return request<ReportSummary[]>(`${API_PREFIX}/incidents/${encodeURIComponent(id)}/reports`, { signal });
}

export function getReport(id: string, signal?: AbortSignal): Promise<Report> {
  return request<Report>(`${API_PREFIX}/reports/${encodeURIComponent(id)}`, { signal });
}

/** Download a report (markdown or json) as a file via the authenticated fetch. */
export async function exportReport(
  id: string,
  format: "markdown" | "json" = "markdown",
): Promise<void> {
  const token = getToken();
  const response = await fetch(
    `${API_BASE_URL}${API_PREFIX}/reports/${encodeURIComponent(id)}/export?format=${format}`,
    {
      method: "GET",
      headers: {
        Accept: format === "json" ? "application/json" : "text/markdown",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      cache: "no-store",
    },
  );

  if (!response.ok) {
    const payload = await readJson(response);
    const parsed = parseErrorEnvelope(payload);
    throw new ApiError({
      code: parsed.code,
      message: parsed.message,
      status: response.status,
      requestId: parsed.requestId,
      details: parsed.details,
    });
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = disposition.match(/filename="?([^";]+)"?/);
  const fileName = match?.[1] ?? `tecxe-report-${id}.${format}`;
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

/* -------------------------------------------------------------------------- */
/* Response policies and approval records (no endpoint execution)             */
/* -------------------------------------------------------------------------- */

export function listResponseActionTypes(signal?: AbortSignal): Promise<ResponseActionType[]> {
  return request<ResponseActionType[]>(`${API_PREFIX}/response/action-types`, { signal });
}

export function listResponsePolicies(signal?: AbortSignal): Promise<ResponsePolicy[]> {
  return request<ResponsePolicy[]>(`${API_PREFIX}/response/policies`, { signal });
}

export function updateResponsePolicy(
  actionType: string,
  patch: ResponsePolicyPatchInput,
): Promise<ResponsePolicy> {
  return request<ResponsePolicy>(
    `${API_PREFIX}/response/policies/${encodeURIComponent(actionType)}`,
    { method: "PATCH", body: patch },
  );
}

export function listResponseActions(
  params: ResponseActionQuery = {},
  signal?: AbortSignal,
): Promise<ResponseAction[]> {
  return request<ResponseAction[]>(`${API_PREFIX}/response/actions`, {
    query: {
      status: params.status,
      incident_id: params.incident_id,
      endpoint_id: params.endpoint_id,
      limit: params.limit,
    },
    signal,
  });
}

export function createResponseAction(input: ResponseActionCreateInput): Promise<ResponseAction> {
  return request<ResponseAction>(`${API_PREFIX}/response/actions`, { method: "POST", body: input });
}

export function decideResponseAction(
  id: string,
  input: ResponseDecisionInput,
): Promise<ResponseAction> {
  return request<ResponseAction>(
    `${API_PREFIX}/response/actions/${encodeURIComponent(id)}/decision`,
    { method: "POST", body: input },
  );
}

/* -------------------------------------------------------------------------- */
/* Health                                                                     */
/* -------------------------------------------------------------------------- */

export function getReadiness(signal?: AbortSignal): Promise<ReadinessResponse> {
  return request<ReadinessResponse>("/health/ready", { auth: false, signal });
}

/* -------------------------------------------------------------------------- */
/* Convenience namespace                                                      */
/* -------------------------------------------------------------------------- */

export const api = {
  login,
  getCurrentUser,
  getOverview,
  listEndpoints,
  getEndpoint,
  revokeEndpoint,
  getEndpointEvents,
  listEvents,
  listEnrollmentTokens,
  createEnrollmentToken,
  revokeEnrollmentToken,
  listUsers,
  createUser,
  updateUser,
  listAuditLogs,
  listAlerts,
  getAlert,
  updateAlert,
  analyzeAlert,
  listIncidents,
  createIncident,
  getIncident,
  updateIncident,
  addIncidentNote,
  unlinkIncidentAlert,
  getIncidentTimeline,
  analyzeIncident,
  createIncidentReport,
  listIncidentReports,
  getReport,
  exportReport,
  listResponseActionTypes,
  listResponsePolicies,
  updateResponsePolicy,
  listResponseActions,
  createResponseAction,
  decideResponseAction,
  getReadiness,
};
