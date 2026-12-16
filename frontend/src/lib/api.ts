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
  AuditLog,
  Endpoint,
  EndpointEventQuery,
  EnrollmentToken,
  EnrollmentTokenCreateInput,
  EnrollmentTokenCreated,
  EventQuery,
  EventRecord,
  LoginResponse,
  Overview,
  ReadinessResponse,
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
  method?: "GET" | "POST" | "PATCH" | "DELETE";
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

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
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

export function login(email: string, password: string): Promise<LoginResponse> {
  return request<LoginResponse>(`${API_PREFIX}/auth/login`, {
    method: "POST",
    body: { email, password },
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
  getReadiness,
};
