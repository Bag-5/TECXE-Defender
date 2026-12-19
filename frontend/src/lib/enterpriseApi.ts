/** Typed client helpers for Phases 59-80 endpoints. */

import { API_BASE_URL, ApiError, getToken, request } from "./api";
import type {
  AiReport,
  ApiKeyRecord,
  AuditEntry,
  AuditVerify,
  ComplianceReport,
  ConsoleCommand,
  ConsoleSession,
  DashboardReport,
  EntityGraph,
  EvalResult,
  ForensicArtifact,
  ForensicCollection,
  GuardrailsResult,
  HostGroup,
  HuntDescribe,
  HuntResult,
  MfaEnrollStart,
  MfaStatus,
  NlQueryResult,
  NotificationChannel,
  NotificationDelivery,
  NotificationRule,
  Playbook,
  PlaybookRun,
  PolicyAssignment,
  PolicyProfile,
  ProcessTreeResult,
  RetentionPolicy,
  SavedQuery,
  SiemRun,
  SiemTarget,
  SsoProvider,
  TelemetryArchive,
  Tenant,
  TicketLink,
  TimelineResult,
  TriageResult,
} from "./enterpriseTypes";

const P = "/api/v1";
type Query = Record<string, string | number | boolean | undefined | null>;
type Body = Record<string, unknown> | unknown[];

function q(value: Query | undefined): Record<string, string | number | boolean | undefined | null> | undefined {
  return value;
}

async function download(path: string, fallbackName: string, accept: string): Promise<void> {
  const token = getToken();
  const response = await fetch(`${API_BASE_URL}${P}${path}`, {
    headers: {
      Accept: accept,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    cache: "no-store",
  });
  if (!response.ok) {
    let message = `Download failed (${response.status}).`;
    let code = "download_failed";
    let requestId: string | null = null;
    try {
      const payload = (await response.json()) as { error?: { message?: string; code?: string; request_id?: string } };
      message = payload.error?.message ?? message;
      code = payload.error?.code ?? code;
      requestId = payload.error?.request_id ?? null;
    } catch {
      // non-JSON error body
    }
    throw new ApiError({ message, code, status: response.status, requestId });
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = disposition.match(/filename="?([^";]+)"?/);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = match?.[1] ?? fallbackName;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

/* --- Hunting --------------------------------------------------------------- */

export const huntingApi = {
  describe: () => request<HuntDescribe>(`${P}/hunting/describe`),
  run: (query: string, limit?: number) =>
    request<HuntResult>(`${P}/hunting/query`, {
      method: "POST",
      body: limit ? { query, limit } : { query },
    }),
  saved: () => request<SavedQuery[]>(`${P}/hunting/saved-queries`),
  createSaved: (body: { name: string; query_text: string; description?: string; is_shared?: boolean }) =>
    request<SavedQuery>(`${P}/hunting/saved-queries`, { method: "POST", body }),
  deleteSaved: (id: string) =>
    request<{ deleted: boolean }>(`${P}/hunting/saved-queries/${encodeURIComponent(id)}`, { method: "DELETE" }),
  timeline: (params: { incident_id?: string; alert_id?: string; limit?: number }) =>
    request<TimelineResult>(`${P}/investigation/timeline`, { query: q(params) }),
  graph: (params: { incident_id?: string; alert_id?: string; endpoint_id?: string; limit?: number }) =>
    request<EntityGraph>(`${P}/investigation/graph`, { query: q(params) }),
  entity: (nodeType: string, value: string) =>
    request<Record<string, unknown>>(
      `${P}/investigation/entities/${encodeURIComponent(nodeType)}/${encodeURIComponent(value)}`,
    ),
  incidentTrees: (incidentId: string) =>
    request<ProcessTreeResult>(`${P}/incidents/${encodeURIComponent(incidentId)}/process-trees`),
  alertTree: (alertId: string) =>
    request<ProcessTreeResult>(`${P}/alerts/${encodeURIComponent(alertId)}/process-tree`),
};

/* --- Console --------------------------------------------------------------- */

export const consoleApi = {
  commands: () => request<{ commands: Record<string, { description?: string; args?: Record<string, unknown> }> | { name: string; description?: string }[]; max_output_chars: number }>(`${P}/console/commands`),
  sessions: () => request<ConsoleSession[]>(`${P}/console/sessions`),
  createSession: (body: { endpoint_id: string; reason: string }) =>
    request<ConsoleSession>(`${P}/console/sessions`, { method: "POST", body }),
  session: (id: string) => request<ConsoleSession & { commands: ConsoleCommand[] }>(`${P}/console/sessions/${encodeURIComponent(id)}`),
  closeSession: (id: string) => request<ConsoleSession>(`${P}/console/sessions/${encodeURIComponent(id)}/close`, { method: "POST" }),
  issue: (id: string, body: { command: string; args: Record<string, unknown> }) =>
    request<ConsoleCommand>(`${P}/console/sessions/${encodeURIComponent(id)}/commands`, { method: "POST", body }),
};

/* --- Forensics ------------------------------------------------------------- */

export const forensicsApi = {
  types: () => request<{ artifacts: string[] | Record<string, string>; max_per_collection: number }>(`${P}/forensics/artifact-types`),
  list: (params: { limit?: number; status?: string } = {}) =>
    request<ForensicCollection[]>(`${P}/forensics/collections`, { query: q(params) }),
  get: (id: string) => request<ForensicCollection>(`${P}/forensics/collections/${encodeURIComponent(id)}`),
  create: (body: { endpoint_id: string; incident_id?: string; artifacts: string[]; reason: string }) =>
    request<ForensicCollection>(`${P}/forensics/collections`, { method: "POST", body }),
  decide: (id: string, body: { approve: boolean; reason: string }) =>
    request<ForensicCollection>(`${P}/forensics/collections/${encodeURIComponent(id)}/decision`, { method: "POST", body }),
  custody: (id: string) =>
    request<Record<string, unknown>>(`${P}/forensics/collections/${encodeURIComponent(id)}/custody`),
};

/* --- Retention ------------------------------------------------------------- */

export const retentionApi = {
  policy: () => request<RetentionPolicy>(`${P}/retention/policy`),
  updatePolicy: (body: { hot_days?: number; archive_days?: number; enabled?: boolean }) =>
    request<RetentionPolicy>(`${P}/retention/policy`, { method: "PATCH", body }),
  archives: () => request<TelemetryArchive[]>(`${P}/retention/archives`),
  run: () => request<Record<string, unknown>>(`${P}/retention/run`, { method: "POST" }),
  verify: (id: string) =>
    request<Record<string, unknown>>(`${P}/retention/archives/${encodeURIComponent(id)}/verify`, { method: "POST" }),
};

/* --- Playbooks ------------------------------------------------------------- */

export const playbooksApi = {
  list: () => request<Playbook[]>(`${P}/playbooks`),
  get: (id: string) => request<Playbook>(`${P}/playbooks/${encodeURIComponent(id)}`),
  create: (body: { name: string; description?: string; definition: Body; trigger?: Record<string, unknown> }) =>
    request<Playbook>(`${P}/playbooks`, { method: "POST", body }),
  setStatus: (id: string, status: string) =>
    request<Playbook>(`${P}/playbooks/${encodeURIComponent(id)}/status`, { method: "POST", body: { status } }),
  run: (id: string, body: { mode: string; incident_id?: string; alert_id?: string }) =>
    request<PlaybookRun>(`${P}/playbooks/${encodeURIComponent(id)}/run`, { method: "POST", body }),
  runs: () => request<PlaybookRun[]>(`${P}/playbook-runs`),
  approve: (runId: string) =>
    request<PlaybookRun>(`${P}/playbook-runs/${encodeURIComponent(runId)}/approve`, { method: "POST" }),
  cancel: (runId: string) =>
    request<PlaybookRun>(`${P}/playbook-runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" }),
};

/* --- Notifications --------------------------------------------------------- */

export const notificationsApi = {
  channels: () => request<NotificationChannel[]>(`${P}/notifications/channels`),
  createChannel: (body: { name: string; kind: string; config: Record<string, unknown> }) =>
    request<NotificationChannel>(`${P}/notifications/channels`, { method: "POST", body }),
  updateChannel: (id: string, body: Record<string, unknown>) =>
    request<NotificationChannel>(`${P}/notifications/channels/${encodeURIComponent(id)}`, { method: "PATCH", body }),
  deleteChannel: (id: string) =>
    request<{ deleted: boolean }>(`${P}/notifications/channels/${encodeURIComponent(id)}`, { method: "DELETE" }),
  testChannel: (id: string) =>
    request<Record<string, unknown>>(`${P}/notifications/channels/${encodeURIComponent(id)}/test`, {
      method: "POST",
      body: {},
    }),
  rules: () => request<NotificationRule[]>(`${P}/notifications/rules`),
  createRule: (body: Record<string, unknown>) =>
    request<NotificationRule>(`${P}/notifications/rules`, { method: "POST", body }),
  deleteRule: (id: string) =>
    request<{ deleted: boolean }>(`${P}/notifications/rules/${encodeURIComponent(id)}`, { method: "DELETE" }),
  deliveries: () => request<NotificationDelivery[]>(`${P}/notifications/deliveries`, { query: { limit: 200 } }),
  send: (body: { channel_ids: string[]; subject: string; body: string }) =>
    request<Record<string, unknown>>(`${P}/notifications/send`, { method: "POST", body }),
};

/* --- Ticketing ------------------------------------------------------------- */

export const ticketingApi = {
  configs: () => request<Record<string, unknown>[]>(`${P}/ticketing/configs`),
  upsertConfig: (body: { provider: string; base_url: string; config: Record<string, unknown> }) =>
    request<Record<string, unknown>>(`${P}/ticketing/configs`, { method: "PUT", body }),
  links: () => request<TicketLink[]>(`${P}/ticketing/links`, { query: { limit: 200 } }),
  createLink: (body: { incident_id: string; provider: string }) =>
    request<TicketLink>(`${P}/ticketing/links`, { method: "POST", body }),
  syncLink: (id: string) =>
    request<TicketLink>(`${P}/ticketing/links/${encodeURIComponent(id)}/sync`, { method: "POST" }),
  syncAll: () => request<Record<string, unknown>>(`${P}/ticketing/sync`, { method: "POST" }),
};

/* --- SIEM and API keys ----------------------------------------------------- */

export const siemApi = {
  targets: () => request<SiemTarget[]>(`${P}/siem/targets`),
  createTarget: (body: { name: string; kind: string; config: Record<string, unknown>; min_severity?: string }) =>
    request<SiemTarget>(`${P}/siem/targets`, { method: "POST", body }),
  updateTarget: (id: string, body: Record<string, unknown>) =>
    request<SiemTarget>(`${P}/siem/targets/${encodeURIComponent(id)}`, { method: "PATCH", body }),
  deleteTarget: (id: string) =>
    request<{ deleted: boolean }>(`${P}/siem/targets/${encodeURIComponent(id)}`, { method: "DELETE" }),
  exportTarget: (id: string) =>
    request<Record<string, unknown>>(`${P}/siem/targets/${encodeURIComponent(id)}/export`, { method: "POST" }),
  runs: () => request<SiemRun[]>(`${P}/siem/runs`, { query: { limit: 200 } }),
  keys: () => request<ApiKeyRecord[]>(`${P}/api-keys`),
  createKey: (body: { name: string; scopes: string[]; expires_in_days?: number }) =>
    request<ApiKeyRecord>(`${P}/api-keys`, { method: "POST", body }),
  revokeKey: (id: string) =>
    request<ApiKeyRecord>(`${P}/api-keys/${encodeURIComponent(id)}`, { method: "DELETE" }),
};

/* --- AI ops ---------------------------------------------------------------- */

export const aiApi = {
  triage: (alertId: string) =>
    request<TriageResult>(`${P}/ai/triage`, { method: "POST", body: { alert_id: alertId } }),
  latestTriage: (alertId: string) =>
    request<TriageResult>(`${P}/ai/triage/${encodeURIComponent(alertId)}`),
  nlQuery: (question: string) =>
    request<NlQueryResult>(`${P}/ai/nl-query`, { method: "POST", body: { question } }),
  report: (incidentId: string, useAi = true) =>
    request<AiReport>(`${P}/ai/incidents/${encodeURIComponent(incidentId)}/report`, {
      method: "POST",
      body: { incident_id: incidentId, use_ai: useAi },
    }),
  reportPdf: (reportId: string) =>
    download(`/ai/reports/${encodeURIComponent(reportId)}/pdf`, `incident-report-${reportId}.pdf`, "application/pdf"),
  guardrails: () => request<GuardrailsResult>(`${P}/ai/guardrails`),
  runEval: () => request<EvalResult>(`${P}/ai/eval`, { method: "POST" }),
};

/* --- Identity -------------------------------------------------------------- */

export const identityApi = {
  mfaStatus: () => request<MfaStatus>(`${P}/auth/mfa/status`),
  mfaStart: () => request<MfaEnrollStart>(`${P}/auth/mfa/enroll/start`, { method: "POST" }),
  mfaConfirm: (code: string) =>
    request<Record<string, unknown>>(`${P}/auth/mfa/enroll/confirm`, { method: "POST", body: { code } }),
  mfaDisable: (code: string) =>
    request<{ mfa_enabled: boolean }>(`${P}/auth/mfa/disable`, { method: "POST", body: { code } }),
  ssoProviders: () => request<SsoProvider[]>(`${P}/sso/providers`),
  createSso: (body: { name: string; issuer: string; client_id: string; client_secret: string; scopes?: string }) =>
    request<SsoProvider>(`${P}/sso/providers`, { method: "POST", body }),
  updateSso: (id: string, body: Record<string, unknown>) =>
    request<SsoProvider>(`${P}/sso/providers/${encodeURIComponent(id)}`, { method: "PATCH", body }),
};

/* --- Enterprise ------------------------------------------------------------ */

export const enterpriseApi = {
  tenants: () => request<Tenant[]>(`${P}/tenants`),
  createTenant: (body: { id: string; name: string }) =>
    request<Tenant>(`${P}/tenants`, { method: "POST", body }),
  updateTenant: (id: string, body: { name?: string; active?: boolean }) =>
    request<Tenant>(`${P}/tenants/${encodeURIComponent(id)}`, { method: "PATCH", body }),
  groups: () => request<HostGroup[]>(`${P}/host-groups`),
  createGroup: (body: { name: string; description?: string; match_tags?: string[]; match_os?: string[]; priority?: number }) =>
    request<HostGroup>(`${P}/host-groups`, { method: "POST", body }),
  deleteGroup: (id: string) =>
    request<{ deleted: boolean }>(`${P}/host-groups/${encodeURIComponent(id)}`, { method: "DELETE" }),
  profiles: () => request<PolicyProfile[]>(`${P}/policy-profiles`),
  getProfile: (id: string) => request<PolicyProfile>(`${P}/policy-profiles/${encodeURIComponent(id)}`),
  createProfile: (body: { name: string; description?: string; definition: Record<string, unknown> }) =>
    request<PolicyProfile>(`${P}/policy-profiles`, { method: "POST", body }),
  setProfileStatus: (id: string, status: string) =>
    request<PolicyProfile>(`${P}/policy-profiles/${encodeURIComponent(id)}/status`, { method: "POST", body: { status } }),
  assignments: () => request<PolicyAssignment[]>(`${P}/policy-assignments`),
  createAssignment: (body: { profile_id: string; group_id?: string; endpoint_id?: string; priority?: number }) =>
    request<PolicyAssignment>(`${P}/policy-assignments`, { method: "POST", body }),
  deleteAssignment: (id: string) =>
    request<{ deleted: boolean }>(`${P}/policy-assignments/${encodeURIComponent(id)}`, { method: "DELETE" }),
  frameworks: () => request<{ id: string; name: string; controls: number }[]>(`${P}/compliance/frameworks`),
  complianceReports: () => request<ComplianceReport[]>(`${P}/compliance/reports`),
  createCompliance: (body: { framework: string }) =>
    request<ComplianceReport>(`${P}/compliance/reports`, { method: "POST", body }),
  getCompliance: (id: string) => request<ComplianceReport>(`${P}/compliance/reports/${encodeURIComponent(id)}`),
  complianceMarkdown: (id: string) =>
    download(`/compliance/reports/${encodeURIComponent(id)}/markdown`, `compliance-${id}.md`, "text/markdown"),
  soc: (periodDays = 30) => request<Record<string, unknown>>(`${P}/dashboards/soc`, { query: { period_days: periodDays } }),
  executive: (periodDays = 30) =>
    request<Record<string, unknown>>(`${P}/dashboards/executive`, { query: { period_days: periodDays } }),
  dashboardReports: () => request<DashboardReport[]>(`${P}/dashboards/reports`, { query: { limit: 100 } }),
  createDashboardReport: (body: { kind: string; period_days: number }) =>
    request<DashboardReport>(`${P}/dashboards/reports`, { method: "POST", body }),
  dashboardPdf: (id: string) =>
    download(`/dashboards/reports/${encodeURIComponent(id)}/pdf`, `dashboard-${id}.pdf`, "application/pdf"),
  auditVerify: () => request<AuditVerify>(`${P}/audit/verify`),
  auditChain: (limit = 100) => request<{ entries: AuditEntry[] }>(`${P}/audit/chain`, { query: { limit } }),
};
