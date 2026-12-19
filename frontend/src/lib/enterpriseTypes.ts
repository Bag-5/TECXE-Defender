/** Types for Phases 59-80 (hunting, response automation, AI ops, enterprise). */

export interface SavedQuery {
  id: string;
  name: string;
  description: string;
  query_text: string;
  owner_id: string | null;
  is_shared: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface HuntResult {
  query: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  took_ms: number;
  aggregated?: boolean;
}

export interface HuntDescribe {
  fields: string[];
  operators: string[];
  pipeline: string[];
  time: string[];
  aggregates: string[];
  example: string;
}

export interface TimelineItem {
  kind: string;
  at: string;
  endpoint_id?: string;
  hostname?: string;
  title: string;
  summary?: string;
  severity?: string;
  rule_id?: string;
  alert_id?: string;
  category?: string;
  event_type?: string;
  event_id?: string;
  indicators?: string[];
}

export interface TimelineResult {
  alert_id: string | null;
  incident_id: string | null;
  hosts: { endpoint_id: string; hostname: string }[];
  items: TimelineItem[];
  total: number;
}

export interface GraphNode {
  id: string;
  type: string;
  value: string;
  count: number;
  [key: string]: unknown;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  count: number;
}

export interface EntityGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
  [key: string]: unknown;
}

export interface ProcessNode {
  event_id?: string;
  name?: string;
  pid?: number | string | null;
  ppid?: number | string | null;
  cmdline?: string;
  event_type?: string;
  occurred_at?: string;
  at?: string;
  children?: ProcessNode[];
  [key: string]: unknown;
}

export interface ProcessTreeResult {
  alert_id?: string;
  incident_id?: string;
  endpoint_id?: string;
  hostname?: string;
  event_count?: number;
  node_count?: number;
  roots: ProcessNode[];
  hosts?: { endpoint_id: string; hostname: string; roots: ProcessNode[]; node_count: number }[];
  truncated?: boolean;
}

export interface ConsoleSession {
  id: string;
  endpoint_id: string;
  reason: string;
  status: string;
  created_at: string;
  closed_at: string | null;
  [key: string]: unknown;
}

export interface ConsoleCommand {
  id: string;
  session_id: string;
  command: string;
  args: Record<string, unknown>;
  status: string;
  output: string | null;
  error: string | null;
  issued_at: string;
  completed_at: string | null;
  [key: string]: unknown;
}

export interface ForensicCollection {
  id: string;
  endpoint_id: string;
  artifacts?: string[];
  artifacts_requested?: string[];
  incident_id: string | null;
  reason: string;
  status: string;
  requested_by_id: string | null;
  approved_by_id: string | null;
  created_at: string;
  decided_at: string | null;
  artifacts_detail?: ForensicArtifact[];
  [key: string]: unknown;
}

export interface ForensicArtifact {
  id: string;
  collection_id: string;
  name: string;
  artifact_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
  [key: string]: unknown;
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  status: string;
  version: number;
  definition?: unknown;
  versions?: { id: string; version: number; change_note: string; definition: unknown; created_at: string }[];
  created_at: string;
  updated_at: string | null;
}

export interface PlaybookRun {
  id: string;
  playbook_id: string;
  mode: string;
  status: string;
  error: string | null;
  steps?: unknown;
  created_at: string;
  finished_at: string | null;
  [key: string]: unknown;
}

export interface NotificationChannel {
  id: string;
  name: string;
  kind: string;
  config: Record<string, unknown>;
  enabled: boolean;
  created_at: string | null;
}

export interface NotificationRule {
  id: string;
  name: string;
  severities: string[];
  categories: string[];
  rule_ids: string[];
  channel_ids: string[];
  on_call: Record<string, unknown>;
  enabled: boolean;
}

export interface NotificationDelivery {
  id: string;
  channel_id: string;
  subject: string;
  status: string;
  attempts: number;
  error: string | null;
  created_at: string | null;
  [key: string]: unknown;
}

export interface TicketLink {
  id: string;
  incident_id: string;
  provider: string;
  external_id: string | null;
  external_key: string | null;
  external_url: string | null;
  external_status: string | null;
  last_synced_at: string | null;
  created_at: string;
}

export interface SiemTarget {
  id: string;
  name: string;
  kind: string;
  config: Record<string, unknown>;
  min_severity: string;
  enabled: boolean;
  created_at: string | null;
}

export interface SiemRun {
  id: string;
  target_id: string;
  status: string;
  count: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface ApiKeyRecord {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  key?: string;
}

export interface TriageResult {
  alert_id: string;
  result: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface NlQueryResult {
  question: string;
  query: string;
  explanation: string;
  valid: boolean;
  executed: boolean;
  requires_confirmation: boolean;
  model: string | null;
}

export interface AiReport {
  id: string;
  incident_id: string;
  title: string;
  status: string;
  created_at: string;
  [key: string]: unknown;
}

export interface GuardrailsResult {
  ok: boolean;
  checks: Record<string, boolean>;
  guard_example?: unknown;
}

export interface EvalResult {
  guardrails: GuardrailsResult;
  ai_eval: Record<string, unknown>;
}

export interface Tenant {
  id: string;
  name: string;
  active: boolean;
  created_at: string | null;
}

export interface HostGroup {
  id: string;
  name: string;
  description: string;
  match_tags: string[];
  match_os: string[];
  priority: number;
  created_at: string | null;
}

export interface PolicyProfile {
  id: string;
  name: string;
  description: string;
  status: string;
  version: number;
  definition?: Record<string, unknown>;
  created_at: string | null;
  updated_at: string | null;
}

export interface PolicyAssignment {
  id: string;
  profile_id: string;
  group_id: string | null;
  endpoint_id: string | null;
  priority: number;
  created_at: string | null;
}

export interface ComplianceReport {
  id: string;
  framework: string;
  title: string;
  period_start: string | null;
  period_end: string | null;
  status: string;
  summary?: Record<string, unknown>;
  body?: Record<string, unknown>;
  created_at: string | null;
}

export interface DashboardReport {
  id: string;
  kind: string;
  period_days: number;
  period_start: string | null;
  period_end: string | null;
  created_at: string | null;
  [key: string]: unknown;
}

export interface AuditEntry {
  id: string;
  actor_type: string;
  actor_id: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  tenant_id: string;
  prev_hash: string | null;
  entry_hash: string | null;
  created_at: string;
}

export interface AuditVerify {
  ok: boolean;
  tenant_id: string;
  checked: number;
  broken_at: string | null;
  reason: string | null;
  last_hash: string | null;
}

export interface SsoProvider {
  id: string;
  name: string;
  issuer: string;
  client_id: string;
  scopes: string;
  enabled: boolean;
}

export interface MfaStatus {
  mfa_enabled: boolean;
  recovery_codes_remaining: number;
}

export interface MfaEnrollStart {
  secret: string;
  provisioning_uri: string;
}

export interface RetentionPolicy {
  tenant_id: string;
  hot_days: number;
  archive_days: number;
  enabled: boolean;
  updated_at: string | null;
}

export interface TelemetryArchive {
  id: string;
  status: string;
  row_count: number;
  file_path: string | null;
  sha256: string | null;
  period_start: string | null;
  period_end: string | null;
  created_at: string | null;
  [key: string]: unknown;
}

export interface DeviceToken {
  id: string;
  device_name: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface ChatResponse {
  answer: string;
  model: string;
  fallback_used: boolean;
  advisory?: boolean;
}
