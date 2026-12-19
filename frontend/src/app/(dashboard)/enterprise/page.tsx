"use client";

import { useState } from "react";

import { listEndpoints } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { enterpriseApi } from "@/lib/enterpriseApi";
import type { AuditEntry, AuditVerify } from "@/lib/enterpriseTypes";
import { errorMessage, useApiData } from "@/lib/hooks";
import { formatTimestamp } from "@/lib/format";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  StatCard,
  StatusBadge,
} from "@/components/ui";

type TabId = "dashboards" | "compliance" | "tenants" | "policy" | "audit";

const TABS: { id: TabId; label: string }[] = [
  { id: "dashboards", label: "Dashboards" },
  { id: "compliance", label: "Compliance" },
  { id: "tenants", label: "Tenants & groups" },
  { id: "policy", label: "Policy profiles" },
  { id: "audit", label: "Audit chain" },
];

function MetricGrid({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data).filter(
    ([, value]) => typeof value === "number" || typeof value === "string" || typeof value === "boolean",
  );
  if (entries.length === 0) return <EmptyState title="No scalar metrics" />;
  return (
    <div className="admin-grid">
      {entries.map(([key, value]) => (
        <StatCard key={key} label={key.replace(/_/g, " ")} value={String(value)} />
      ))}
    </div>
  );
}

function DashboardsTab() {
  const [period, setPeriod] = useState(30);
  const soc = useApiData(() => enterpriseApi.soc(period), [period]);
  const exec = useApiData(() => enterpriseApi.executive(period), [period]);
  const reports = useApiData(() => enterpriseApi.dashboardReports(), []);
  const [error, setError] = useState<string | null>(null);

  async function generate(kind: "soc" | "executive") {
    setError(null);
    try {
      await enterpriseApi.createDashboardReport({ kind, period_days: period });
      reports.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card
        title="SOC metrics"
        subtitle={`Last ${period} days`}
        actions={
          <div className="button-row">
            <select className="input input-select" value={period} onChange={(event) => setPeriod(Number(event.target.value))}>
              {[7, 30, 90, 180, 365].map((days) => (
                <option key={days} value={days}>
                  {days} days
                </option>
              ))}
            </select>
            <button type="button" className="button button-small" onClick={() => void generate("soc")}>
              Snapshot SOC
            </button>
            <button type="button" className="button button-small" onClick={() => void generate("executive")}>
              Snapshot exec
            </button>
          </div>
        }
      >
        {soc.loading ? (
          <LoadingBlock />
        ) : soc.error ? (
          <ErrorBanner message={soc.error} onRetry={soc.refresh} />
        ) : soc.data ? (
          <MetricGrid data={soc.data} />
        ) : null}
        {error ? <ErrorBanner message={error} /> : null}
      </Card>

      <Card title="Executive posture">
        {exec.loading ? (
          <LoadingBlock />
        ) : exec.data ? (
          <MetricGrid data={exec.data} />
        ) : exec.error ? (
          <ErrorBanner message={exec.error} onRetry={exec.refresh} />
        ) : null}
      </Card>

      <Card title="Saved dashboard reports">
        {(reports.data ?? []).length === 0 ? (
          <EmptyState title="No snapshots yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Kind</th>
                <th>Period</th>
                <th>Created</th>
                <th>PDF</th>
                <th />
              </tr>
            }
          >
            {(reports.data ?? []).map((report) => (
              <tr key={report.id}>
                <td>{report.kind}</td>
                <td className="cell-mono">{report.period_days}d</td>
                <td className="nowrap cell-mono">{report.created_at ? formatTimestamp(report.created_at) : "—"}</td>
                <td>
                  <StatusBadge status={(report as { has_pdf?: boolean }).has_pdf ? "available" : "none"} />
                </td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void enterpriseApi.dashboardPdf(report.id)}>
                    Download
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}

function ComplianceTab() {
  const frameworks = useApiData(() => enterpriseApi.frameworks(), []);
  const reports = useApiData(() => enterpriseApi.complianceReports(), []);
  const [framework, setFramework] = useState("cis");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function generate() {
    setBusy(true);
    setError(null);
    try {
      await enterpriseApi.createCompliance({ framework });
      reports.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="section-stack">
      <Card title="Generate a report" subtitle="Evaluated from live configuration and telemetry over the period.">
        <div className="filter-row">
          <label className="field">
            <span className="field-label">Framework</span>
            <select className="input input-select" value={framework} onChange={(event) => setFramework(event.target.value)}>
              {(frameworks.data ?? []).length > 0
                ? (frameworks.data ?? []).map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name} ({item.controls} controls)
                    </option>
                  ))
                : ["cis", "iso27001", "soc2", "pci_dss"].map((id) => (
                    <option key={id} value={id}>
                      {id}
                    </option>
                  ))}
            </select>
          </label>
          <button type="button" className="button button-primary" disabled={busy} onClick={() => void generate()}>
            Generate
          </button>
        </div>
        {error ? <ErrorBanner message={error} /> : null}
      </Card>

      <Card title="Reports">
        {(reports.data ?? []).length === 0 ? (
          <EmptyState title="No compliance reports yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Framework</th>
                <th>Title</th>
                <th>Score</th>
                <th>Created</th>
                <th />
              </tr>
            }
          >
            {(reports.data ?? []).map((report) => (
              <tr key={report.id}>
                <td>{report.framework}</td>
                <td>{report.title}</td>
                <td className="cell-mono">
                  {typeof report.summary?.score === "number" ? `${report.summary.score}%` : "—"}
                </td>
                <td className="nowrap cell-mono">{report.created_at ? formatTimestamp(report.created_at) : "—"}</td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void enterpriseApi.complianceMarkdown(report.id)}>
                    Markdown
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}

function TenantsTab() {
  const tenants = useApiData(() => enterpriseApi.tenants(), []);
  const groups = useApiData(() => enterpriseApi.groups(), []);
  const [tenantId, setTenantId] = useState("");
  const [tenantName, setTenantName] = useState("");
  const [groupName, setGroupName] = useState("");
  const [groupTags, setGroupTags] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function createTenant() {
    setError(null);
    try {
      await enterpriseApi.createTenant({ id: tenantId.trim(), name: tenantName.trim() });
      setTenantId("");
      setTenantName("");
      tenants.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function createGroup() {
    setError(null);
    try {
      await enterpriseApi.createGroup({
        name: groupName.trim(),
        match_tags: groupTags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
      });
      setGroupName("");
      setGroupTags("");
      groups.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      {error ? <ErrorBanner message={error} /> : null}
      <Card title="Tenants">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Slug / id</span>
              <input className="input" value={tenantId} onChange={(event) => setTenantId(event.target.value)} placeholder="acme" />
            </label>
            <label className="field">
              <span className="field-label">Display name</span>
              <input className="input" value={tenantName} onChange={(event) => setTenantName(event.target.value)} />
            </label>
            <button type="button" className="button button-primary" disabled={!tenantId.trim() || !tenantName.trim()} onClick={() => void createTenant()}>
              Create tenant
            </button>
          </div>
          {(tenants.data ?? []).length === 0 ? (
            <EmptyState title="No tenants" />
          ) : (
            <DataTable
              head={
                <tr>
                  <th>ID</th>
                  <th>Name</th>
                  <th>Active</th>
                </tr>
              }
            >
              {(tenants.data ?? []).map((tenant) => (
                <tr key={tenant.id}>
                  <td className="cell-mono">{tenant.id}</td>
                  <td>{tenant.name}</td>
                  <td>
                    <StatusBadge status={tenant.active ? "active" : "disabled"} />
                  </td>
                </tr>
              ))}
            </DataTable>
          )}
        </div>
      </Card>

      <Card title="Host groups" subtitle="Endpoints match by tags or OS; higher priority wins.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={groupName} onChange={(event) => setGroupName(event.target.value)} />
            </label>
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Match tags (comma separated)</span>
              <input className="input" value={groupTags} onChange={(event) => setGroupTags(event.target.value)} placeholder="finance, windows" />
            </label>
            <button type="button" className="button button-primary" disabled={!groupName.trim()} onClick={() => void createGroup()}>
              Create group
            </button>
          </div>
          {(groups.data ?? []).length === 0 ? (
            <EmptyState title="No host groups" />
          ) : (
            <DataTable
              head={
                <tr>
                  <th>Name</th>
                  <th>Tags</th>
                  <th>OS</th>
                  <th>Priority</th>
                  <th />
                </tr>
              }
            >
              {(groups.data ?? []).map((group) => (
                <tr key={group.id}>
                  <td>{group.name}</td>
                  <td>{group.match_tags.join(", ") || "—"}</td>
                  <td>{group.match_os.join(", ") || "any"}</td>
                  <td className="cell-mono">{group.priority}</td>
                  <td className="row-actions">
                    <button
                      type="button"
                      className="button button-small button-danger-ghost"
                      onClick={() => void enterpriseApi.deleteGroup(group.id).then(groups.refresh)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </DataTable>
          )}
        </div>
      </Card>
    </div>
  );
}

function PolicyTab() {
  const profiles = useApiData(() => enterpriseApi.profiles(), []);
  const assignments = useApiData(() => enterpriseApi.assignments(), []);
  const groups = useApiData(() => enterpriseApi.groups(), []);
  const endpoints = useApiData((signal) => listEndpoints(signal), []);
  const [name, setName] = useState("");
  const [definition, setDefinition] = useState("{\n  \"scan_interval_seconds\": 300\n}");
  const [profileId, setProfileId] = useState("");
  const [groupId, setGroupId] = useState("");
  const [endpointId, setEndpointId] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function createProfile() {
    setError(null);
    try {
      const parsed = JSON.parse(definition) as Record<string, unknown>;
      await enterpriseApi.createProfile({ name: name.trim(), definition: parsed });
      setName("");
      profiles.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function createAssignment() {
    if (!profileId) return;
    setError(null);
    try {
      await enterpriseApi.createAssignment({
        profile_id: profileId,
        group_id: groupId || undefined,
        endpoint_id: endpointId || undefined,
      });
      assignments.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      {error ? <ErrorBanner message={error} /> : null}
      <Card title="New policy profile">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <button type="button" className="button button-primary" disabled={!name.trim()} onClick={() => void createProfile()}>
              Create profile
            </button>
          </div>
          <label className="field">
            <span className="field-label">Definition (JSON)</span>
            <textarea className="input" rows={5} value={definition} onChange={(event) => setDefinition(event.target.value)} spellCheck={false} />
          </label>
        </div>
      </Card>

      <Card title="Profiles">
        {(profiles.data ?? []).length === 0 ? (
          <EmptyState title="No policy profiles" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Status</th>
                <th>Version</th>
                <th>Updated</th>
                <th />
              </tr>
            }
          >
            {(profiles.data ?? []).map((profile) => (
              <tr key={profile.id}>
                <td>{profile.name}</td>
                <td>
                  <StatusBadge status={profile.status} />
                </td>
                <td className="cell-mono">{profile.version}</td>
                <td className="nowrap cell-mono">{profile.updated_at ? formatTimestamp(profile.updated_at) : "—"}</td>
                <td className="row-actions">
                  <button
                    type="button"
                    className="button button-small"
                    onClick={() =>
                      void enterpriseApi
                        .setProfileStatus(profile.id, profile.status === "active" ? "disabled" : "active")
                        .then(profiles.refresh)
                    }
                  >
                    {profile.status === "active" ? "Disable" : "Activate"}
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>

      <Card title="Assignments">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Profile</span>
              <select className="input input-select" value={profileId} onChange={(event) => setProfileId(event.target.value)}>
                <option value="">Select…</option>
                {(profiles.data ?? []).map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">Host group</span>
              <select className="input input-select" value={groupId} onChange={(event) => setGroupId(event.target.value)}>
                <option value="">None</option>
                {(groups.data ?? []).map((group) => (
                  <option key={group.id} value={group.id}>
                    {group.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">Endpoint</span>
              <select className="input input-select" value={endpointId} onChange={(event) => setEndpointId(event.target.value)}>
                <option value="">None</option>
                {(endpoints.data ?? []).map((endpoint) => (
                  <option key={endpoint.id} value={endpoint.id}>
                    {endpoint.hostname}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="button button-primary" disabled={!profileId} onClick={() => void createAssignment()}>
              Assign
            </button>
          </div>
          {(assignments.data ?? []).length === 0 ? (
            <EmptyState title="No assignments" />
          ) : (
            <DataTable
              head={
                <tr>
                  <th>Profile</th>
                  <th>Group</th>
                  <th>Endpoint</th>
                  <th>Priority</th>
                  <th />
                </tr>
              }
            >
              {(assignments.data ?? []).map((assignment) => (
                <tr key={assignment.id}>
                  <td className="cell-mono">{assignment.profile_id.slice(0, 8)}…</td>
                  <td className="cell-mono">{assignment.group_id ? `${assignment.group_id.slice(0, 8)}…` : "—"}</td>
                  <td className="cell-mono">{assignment.endpoint_id ? `${assignment.endpoint_id.slice(0, 8)}…` : "—"}</td>
                  <td className="cell-mono">{assignment.priority}</td>
                  <td className="row-actions">
                    <button
                      type="button"
                      className="button button-small button-danger-ghost"
                      onClick={() => void enterpriseApi.deleteAssignment(assignment.id).then(assignments.refresh)}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </DataTable>
          )}
        </div>
      </Card>
    </div>
  );
}

function AuditTab() {
  const [verify, setVerify] = useState<AuditVerify | null>(null);
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runVerify() {
    setBusy(true);
    setError(null);
    try {
      setVerify(await enterpriseApi.auditVerify());
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function loadChain() {
    setBusy(true);
    setError(null);
    try {
      const chain = await enterpriseApi.auditChain(200);
      setEntries(chain.entries);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="section-stack">
      <Card
        title="Hash-chain integrity"
        subtitle="Each audit entry commits to the previous one; a broken link means tampering."
        actions={
          <div className="button-row">
            <button type="button" className="button button-small" disabled={busy} onClick={() => void runVerify()}>
              Verify chain
            </button>
            <button type="button" className="button button-small" disabled={busy} onClick={() => void loadChain()}>
              Load entries
            </button>
          </div>
        }
      >
        {verify ? (
          <div className={`banner ${verify.ok ? "banner-success" : "banner-error"}`}>
            <strong>{verify.ok ? "Chain intact" : "Chain broken"}</strong> · checked {verify.checked} entries
            {verify.broken_at ? ` · broken at ${verify.broken_at}` : ""}
            {verify.reason ? ` · ${verify.reason}` : ""}
          </div>
        ) : (
          <p className="muted-text">Run a verification to check the tenant chain.</p>
        )}
        {error ? <ErrorBanner message={error} /> : null}
      </Card>

      {entries ? (
        <Card title="Audit entries">
          {entries.length === 0 ? (
            <EmptyState title="No hash-chained entries" />
          ) : (
            <DataTable
              head={
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Entry hash</th>
                </tr>
              }
            >
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td className="nowrap cell-mono">{formatTimestamp(entry.created_at)}</td>
                  <td className="cell-mono">
                    {entry.actor_type}:{entry.actor_id ? entry.actor_id.slice(0, 8) : "—"}
                  </td>
                  <td>{entry.action}</td>
                  <td className="cell-mono">
                    {entry.target_type ?? "—"}
                    {entry.target_id ? `:${entry.target_id.slice(0, 8)}` : ""}
                  </td>
                  <td className="cell-mono">{entry.entry_hash ? `${entry.entry_hash.slice(0, 16)}…` : "—"}</td>
                </tr>
              ))}
            </DataTable>
          )}
        </Card>
      ) : null}
    </div>
  );
}

export default function EnterprisePage() {
  const { isAdmin } = useAuth();
  const [tab, setTab] = useState<TabId>("dashboards");
  const visibleTabs = TABS.filter(
    (item) => item.id !== "tenants" && item.id !== "audit" || isAdmin,
  );

  return (
    <div className="page-stack">
      <PageHeader
        title="Enterprise"
        description="Company-wide views: overall security health, paperwork for audits and regulations, groups of computers, shared settings, and a tamper-proof record of who did what."
      />
      <div className="button-row">
        {visibleTabs.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`button button-small ${tab === item.id ? "button-primary" : ""}`}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>
      {tab === "dashboards" ? <DashboardsTab /> : null}
      {tab === "compliance" ? <ComplianceTab /> : null}
      {tab === "tenants" && isAdmin ? <TenantsTab /> : null}
      {tab === "policy" ? <PolicyTab /> : null}
      {tab === "audit" && isAdmin ? <AuditTab /> : null}
    </div>
  );
}
