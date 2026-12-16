/**
 * Shared API types for the TECXE-Defender dashboard.
 *
 * These mirror the FastAPI response models exposed under /api/v1. They are
 * intentionally structural (plain object shapes) rather than classes so that
 * they can be used directly for parsed JSON responses.
 */

export type Role = "admin" | "analyst" | "viewer";

export type EndpointStatus = "online" | "offline" | "revoked";

export type EventCategory =
  | "process"
  | "file"
  | "network"
  | "account"
  | "system"
  | "agent"
  | "detection";

export const EVENT_CATEGORIES: readonly EventCategory[] = [
  "process",
  "file",
  "network",
  "account",
  "system",
  "agent",
  "detection",
];

export const ROLES: readonly Role[] = ["admin", "analyst", "viewer"];

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface LoginResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: User;
}

export interface EndpointHealth {
  recorded_at: string;
  agent_version: string;
  uptime_seconds: number;
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  queue_pending: number;
  queue_dropped: number;
  collectors: Record<string, string>;
}

export interface Endpoint {
  id: string;
  hostname: string;
  device_id: string;
  os_name: string;
  os_version: string;
  architecture: string;
  agent_version: string;
  ip_address: string;
  status: EndpointStatus;
  registered_at: string;
  last_seen_at: string | null;
  latest_health: EndpointHealth | null;
}

export interface EventRecord {
  id: string;
  event_id: string;
  endpoint_id: string;
  schema_version: string;
  source: string;
  category: string;
  event_type: string;
  occurred_at: string;
  received_at: string;
  payload: Record<string, unknown>;
}

export interface Overview {
  endpoints_total: number;
  endpoints_online: number;
  endpoints_offline: number;
  endpoints_revoked: number;
  events_total: number;
  events_last_24h: number;
  events_by_category_last_24h: Record<string, number>;
  recent_events: EventRecord[];
}

export interface EnrollmentToken {
  id: string;
  label: string;
  created_at: string;
  expires_at: string;
  used_at: string | null;
  used_by_endpoint_id: string | null;
  revoked_at: string | null;
}

export interface EnrollmentTokenCreated {
  id: string;
  token: string;
  label: string;
  expires_at: string;
}

export interface AuditLog {
  id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface ReadinessResponse {
  status: string;
  service: string;
  version: string;
  checks: Record<string, unknown>;
}

export interface UserCreateInput {
  email: string;
  full_name: string;
  password: string;
  role: Role;
}

export interface UserPatchInput {
  full_name?: string;
  role?: Role;
  is_active?: boolean;
  password?: string;
}

export interface EnrollmentTokenCreateInput {
  label: string;
  ttl_seconds?: number;
}

export interface EventQuery {
  limit?: number;
  endpoint_id?: string;
  category?: string;
  event_type?: string;
}

export interface EndpointEventQuery {
  limit?: number;
  category?: string;
}
