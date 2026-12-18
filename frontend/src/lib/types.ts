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

/* -------------------------------------------------------------------------- */
/* Alerts & detections                                                        */
/* -------------------------------------------------------------------------- */

export interface Alert {
  id: string;
  endpoint_id: string;
  detection_id: string | null;
  title: string;
  description: string;
  category: string;
  rule_id: string;
  severity: string;
  confidence: number;
  status: string;
  evidence: Record<string, unknown>;
  event_ids: unknown[];
  techniques: unknown[];
  recommended_action: string;
  created_at: string;
  updated_at: string;
  acknowledged_at: string | null;
  acknowledged_by_id: string | null;
  closed_at: string | null;
  ai_analysis: Record<string, unknown> | null;
  ai_model: string | null;
}

export interface Detection {
  id: string;
  endpoint_id: string;
  rule_id: string;
  name: string;
  category: string;
  description: string;
  severity: string;
  confidence: number;
  recommended_action: string;
  evidence: Record<string, unknown>;
  event_ids: unknown[];
  techniques: unknown[];
  occurred_at: string;
  created_at: string;
}

export interface AiAnalysis {
  id: string;
  target_type: string;
  target_id: string;
  status: string;
  model: string | null;
  primary_model: string;
  fallback_used: boolean;
  prompt_version: string;
  result: Record<string, unknown> | null;
  error: string | null;
  latency_ms: number | null;
  created_at: string;
}

/* -------------------------------------------------------------------------- */
/* Incidents                                                                  */
/* -------------------------------------------------------------------------- */

export interface IncidentAlertLink {
  alert_id: string;
  linked_at: string;
  reason: string;
  title: string;
  severity: string;
  status: string;
  endpoint_id: string;
}

export interface IncidentNote {
  id: string;
  incident_id: string;
  author_email: string;
  content: string;
  created_at: string;
}

export interface Incident {
  id: string;
  title: string;
  summary: string;
  status: string;
  severity: string;
  assigned_to_id: string | null;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  alert_count: number;
  endpoint_ids: string[];
  ai_summary: Record<string, unknown> | null;
}

export interface TechniqueHypothesis {
  technique: string;
  basis: string;
  evidence_class: string;
  sources: string[];
}

export interface IncidentDetail extends Incident {
  alerts: IncidentAlertLink[];
  notes: IncidentNote[];
  technique_hypotheses: TechniqueHypothesis[];
}

export interface TimelineItem {
  timestamp: string;
  kind: string;
  summary: string;
  evidence_class: string;
  ref_id: string;
  endpoint_id: string | null;
  severity: string | null;
  details: Record<string, unknown>;
}

export interface IncidentTimeline {
  incident_id: string;
  generated_at: string;
  items: TimelineItem[];
  process_chains: Record<string, unknown>[];
  relationships: Record<string, unknown>[];
  potential_techniques: TechniqueHypothesis[];
  summary: string;
}

/* -------------------------------------------------------------------------- */
/* Reports                                                                    */
/* -------------------------------------------------------------------------- */

export interface Report {
  id: string;
  incident_id: string;
  title: string;
  version: number;
  generated_by_id: string | null;
  content: Record<string, unknown>;
  markdown: string;
  created_at: string;
}

export interface ReportSummary {
  id: string;
  incident_id: string;
  title: string;
  version: number;
  created_at: string;
}

export type ReportExportFormat = "markdown" | "json";

/* -------------------------------------------------------------------------- */
/* Response engine & policies                                                 */
/* -------------------------------------------------------------------------- */

export interface ResponseActionType {
  action_type: string;
  name: string;
  response_level: number;
  description: string;
  execution_mode: "automatic" | "approval_required" | "manual_only";
}

export interface ResponsePolicy {
  id: string;
  action_type: string;
  name: string;
  response_level: number;
  enabled: boolean;
  approval_ttl_seconds: number;
  description: string;
  updated_by_id: string | null;
  updated_at: string;
}

export interface ApprovalDecision {
  id: string;
  response_action_id: string;
  decision: string;
  decided_by_id: string | null;
  decided_by_email: string;
  reason: string;
  decided_at: string;
  expires_at: string | null;
}

export interface ResponseAction {
  id: string;
  incident_id: string | null;
  endpoint_id: string;
  action_type: string;
  response_level: number;
  parameters: Record<string, unknown>;
  status: string;
  requested_by_id: string | null;
  approved_by_id: string | null;
  approval_expires_at: string | null;
  decided_at: string | null;
  result: Record<string, unknown> | null;
  failure_reason: string | null;
  created_at: string;
  updated_at: string;
  policy_name: string | null;
  approval: ApprovalDecision | null;
}

/* -------------------------------------------------------------------------- */
/* Request / query shapes used by api.ts                                      */
/* -------------------------------------------------------------------------- */

export interface AlertQuery {
  limit?: number;
  endpoint_id?: string;
  status?: string;
  severity?: string;
  category?: string;
  rule_id?: string;
}

export interface AlertPatchInput {
  status?: string;
  note?: string;
}

export interface IncidentQuery {
  limit?: number;
  status?: string;
  severity?: string;
}

export interface IncidentCreateInput {
  title: string;
  summary?: string;
  severity?: string;
  alert_ids?: string[];
}

export interface IncidentPatchInput {
  title?: string;
  summary?: string;
  status?: string;
  severity?: string;
  assigned_to_id?: string;
}

export interface ReportCreateInput {
  title?: string;
  include_ai?: boolean;
}

export interface ResponseActionQuery {
  limit?: number;
  status?: string;
  incident_id?: string;
  endpoint_id?: string;
}

export interface ResponseActionCreateInput {
  incident_id?: string;
  endpoint_id: string;
  action_type: string;
  parameters: Record<string, unknown>;
  justification: string;
}

export interface ResponseDecisionInput {
  decision: "approve" | "reject";
  reason: string;
}

export interface ResponsePolicyPatchInput {
  enabled?: boolean;
  approval_ttl_seconds?: number;
}
