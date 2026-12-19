"use client";

import { useState } from "react";

import { listIncidents } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { notificationsApi, retentionApi, siemApi, ticketingApi } from "@/lib/enterpriseApi";
import type { ApiKeyRecord } from "@/lib/enterpriseTypes";
import { errorMessage, useApiData } from "@/lib/hooks";
import { formatTimestamp } from "@/lib/format";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

const CHANNEL_KINDS = ["webhook", "slack", "teams", "pagerduty", "email"];
const SIEM_KINDS = ["syslog_cef", "splunk_hec", "elastic_http", "sentinel_http", "webhook"];
const SEVERITIES = ["informational", "low", "medium", "high", "critical"];

type TabId = "notifications" | "ticketing" | "siem" | "retention" | "apikeys";

const TABS: { id: TabId; label: string }[] = [
  { id: "notifications", label: "Notifications" },
  { id: "ticketing", label: "Ticketing" },
  { id: "siem", label: "SIEM export" },
  { id: "retention", label: "Retention" },
  { id: "apikeys", label: "API keys" },
];

function NotificationsTab() {
  const channels = useApiData(() => notificationsApi.channels(), []);
  const rules = useApiData(() => notificationsApi.rules(), []);
  const deliveries = useApiData(() => notificationsApi.deliveries(), []);

  const [name, setName] = useState("");
  const [kind, setKind] = useState("webhook");
  const [config, setConfig] = useState('{\n  "url": "https://example.com/hook"\n}');
  const [error, setError] = useState<string | null>(null);

  async function createChannel() {
    setError(null);
    try {
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(config);
      } catch {
        throw new Error("Config must be valid JSON.");
      }
      await notificationsApi.createChannel({ name: name.trim(), kind, config: parsed });
      setName("");
      channels.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function testChannel(id: string) {
    setError(null);
    try {
      await notificationsApi.testChannel(id);
      deliveries.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card title="New channel" subtitle="Secrets are stored server-side and never echoed back.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <label className="field">
              <span className="field-label">Kind</span>
              <select className="input input-select" value={kind} onChange={(event) => setKind(event.target.value)}>
                {CHANNEL_KINDS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field">
            <span className="field-label">Config (JSON)</span>
            <textarea className="input" rows={5} value={config} onChange={(event) => setConfig(event.target.value)} spellCheck={false} />
          </label>
          <button type="button" className="button button-primary" disabled={!name.trim()} onClick={() => void createChannel()}>
            Create channel
          </button>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      <Card title="Channels">
        {channels.loading ? (
          <LoadingBlock />
        ) : (channels.data ?? []).length === 0 ? (
          <EmptyState title="No channels yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Enabled</th>
                <th />
              </tr>
            }
          >
            {(channels.data ?? []).map((channel) => (
              <tr key={channel.id}>
                <td>{channel.name}</td>
                <td>{channel.kind}</td>
                <td>
                  <StatusBadge status={channel.enabled ? "enabled" : "disabled"} />
                </td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void testChannel(channel.id)}>
                    Send test
                  </button>
                  <button
                    type="button"
                    className="button button-small button-danger-ghost"
                    onClick={() => void notificationsApi.deleteChannel(channel.id).then(channels.refresh)}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>

      <Card title="Routing rules">
        {(rules.data ?? []).length === 0 ? (
          <EmptyState title="No routing rules" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Severities</th>
                <th>Channels</th>
                <th>Enabled</th>
              </tr>
            }
          >
            {(rules.data ?? []).map((rule) => (
              <tr key={rule.id}>
                <td>{rule.name}</td>
                <td>{rule.severities.join(", ") || "any"}</td>
                <td className="cell-mono">{rule.channel_ids.map((id) => id.slice(0, 8)).join(", ")}</td>
                <td>
                  <StatusBadge status={rule.enabled ? "enabled" : "disabled"} />
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>

      <Card title="Recent deliveries">
        {(deliveries.data ?? []).length === 0 ? (
          <EmptyState title="No deliveries yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Created</th>
                <th>Subject</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Error</th>
              </tr>
            }
          >
            {(deliveries.data ?? []).map((delivery) => (
              <tr key={delivery.id}>
                <td className="nowrap cell-mono">{delivery.created_at ? formatTimestamp(delivery.created_at) : "—"}</td>
                <td>{delivery.subject}</td>
                <td>
                  <StatusBadge status={delivery.status} />
                </td>
                <td className="cell-mono">{delivery.attempts}</td>
                <td className="cell-sub">{delivery.error ?? ""}</td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}

function TicketingTab() {
  const links = useApiData(() => ticketingApi.links(), []);
  const incidents = useApiData((signal) => listIncidents({ limit: 200 }, signal), []);
  const [provider, setProvider] = useState("jira");
  const [incidentId, setIncidentId] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function createLink() {
    if (!incidentId) return;
    setError(null);
    try {
      await ticketingApi.createLink({ incident_id: incidentId, provider });
      links.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card title="Link an incident to a ticket">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Provider</span>
              <select className="input input-select" value={provider} onChange={(event) => setProvider(event.target.value)}>
                <option value="jira">Jira</option>
                <option value="servicenow">ServiceNow</option>
              </select>
            </label>
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Incident</span>
              <select className="input input-select" value={incidentId} onChange={(event) => setIncidentId(event.target.value)}>
                <option value="">Select…</option>
                {(incidents.data ?? []).map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    {incident.title}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="button button-primary" disabled={!incidentId} onClick={() => void createLink()}>
              Create ticket
            </button>
            <button type="button" className="button" onClick={() => void ticketingApi.syncAll().then(links.refresh)}>
              Sync all
            </button>
          </div>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      <Card title="Ticket links">
        {(links.data ?? []).length === 0 ? (
          <EmptyState title="No linked tickets" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Provider</th>
                <th>Ticket</th>
                <th>Status</th>
                <th>Last synced</th>
                <th />
              </tr>
            }
          >
            {(links.data ?? []).map((link) => (
              <tr key={link.id}>
                <td>{link.provider}</td>
                <td className="cell-mono">
                  {link.external_url ? (
                    <a href={link.external_url} target="_blank" rel="noreferrer">
                      {link.external_key ?? link.external_id}
                    </a>
                  ) : (
                    "pending"
                  )}
                </td>
                <td>{link.external_status ?? "—"}</td>
                <td className="nowrap cell-mono">{link.last_synced_at ? formatTimestamp(link.last_synced_at) : "never"}</td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void ticketingApi.syncLink(link.id).then(links.refresh)}>
                    Sync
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

function SiemTab() {
  const targets = useApiData(() => siemApi.targets(), []);
  const runs = useApiData(() => siemApi.runs(), []);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("webhook");
  const [minSeverity, setMinSeverity] = useState("medium");
  const [config, setConfig] = useState('{\n  "url": "https://example.com/ingest"\n}');
  const [error, setError] = useState<string | null>(null);

  async function createTarget() {
    setError(null);
    try {
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(config);
      } catch {
        throw new Error("Config must be valid JSON.");
      }
      await siemApi.createTarget({ name: name.trim(), kind, config: parsed, min_severity: minSeverity });
      setName("");
      targets.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card title="New export target">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <label className="field">
              <span className="field-label">Kind</span>
              <select className="input input-select" value={kind} onChange={(event) => setKind(event.target.value)}>
                {SIEM_KINDS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">Min severity</span>
              <select className="input input-select" value={minSeverity} onChange={(event) => setMinSeverity(event.target.value)}>
                {SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {severity}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field">
            <span className="field-label">Config (JSON)</span>
            <textarea className="input" rows={4} value={config} onChange={(event) => setConfig(event.target.value)} spellCheck={false} />
          </label>
          <button type="button" className="button button-primary" disabled={!name.trim()} onClick={() => void createTarget()}>
            Create target
          </button>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      <Card title="Targets">
        {(targets.data ?? []).length === 0 ? (
          <EmptyState title="No SIEM targets" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Min severity</th>
                <th>Enabled</th>
                <th />
              </tr>
            }
          >
            {(targets.data ?? []).map((target) => (
              <tr key={target.id}>
                <td>{target.name}</td>
                <td>{target.kind}</td>
                <td>{target.min_severity}</td>
                <td>
                  <StatusBadge status={target.enabled ? "enabled" : "disabled"} />
                </td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void siemApi.exportTarget(target.id).then(runs.refresh)}>
                    Export now
                  </button>
                  <button
                    type="button"
                    className="button button-small button-danger-ghost"
                    onClick={() => void siemApi.deleteTarget(target.id).then(targets.refresh)}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>

      <Card title="Recent export runs">
        {(runs.data ?? []).length === 0 ? (
          <EmptyState title="No export runs yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Started</th>
                <th>Status</th>
                <th>Count</th>
                <th>Error</th>
              </tr>
            }
          >
            {(runs.data ?? []).map((run) => (
              <tr key={run.id}>
                <td className="nowrap cell-mono">{formatTimestamp(run.started_at)}</td>
                <td>
                  <StatusBadge status={run.status} />
                </td>
                <td className="cell-mono">{run.count}</td>
                <td className="cell-sub">{run.error ?? ""}</td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}

function RetentionTab() {
  const policy = useApiData(() => retentionApi.policy(), []);
  const archives = useApiData(() => retentionApi.archives(), []);
  const [hotDays, setHotDays] = useState("");
  const [archiveDays, setArchiveDays] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function savePolicy() {
    setError(null);
    try {
      await retentionApi.updatePolicy({
        hot_days: hotDays ? Number(hotDays) : undefined,
        archive_days: archiveDays ? Number(archiveDays) : undefined,
      });
      setHotDays("");
      setArchiveDays("");
      policy.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card title="Retention policy" subtitle={policy.data ? `Updated ${policy.data.updated_at ? formatTimestamp(policy.data.updated_at) : "never"}` : undefined}>
        {policy.loading ? (
          <LoadingBlock />
        ) : (
          <div className="form-stack">
            <p className="muted-text">
              Hot: {policy.data?.hot_days ?? "?"} days · Archive: {policy.data?.archive_days ?? "?"} days ·{" "}
              {policy.data?.enabled ? "enabled" : "disabled"}
            </p>
            <div className="filter-row">
              <label className="field">
                <span className="field-label">Hot days</span>
                <input className="input" type="number" min={1} value={hotDays} placeholder={String(policy.data?.hot_days ?? "")} onChange={(event) => setHotDays(event.target.value)} />
              </label>
              <label className="field">
                <span className="field-label">Archive days</span>
                <input className="input" type="number" min={1} value={archiveDays} placeholder={String(policy.data?.archive_days ?? "")} onChange={(event) => setArchiveDays(event.target.value)} />
              </label>
              <button type="button" className="button button-primary" onClick={() => void savePolicy()}>
                Save
              </button>
              <button type="button" className="button" onClick={() => void retentionApi.run().then(archives.refresh)}>
                Archive now
              </button>
            </div>
            {error ? <ErrorBanner message={error} /> : null}
          </div>
        )}
      </Card>

      <Card title="Archives">
        {(archives.data ?? []).length === 0 ? (
          <EmptyState title="No archives yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Period</th>
                <th>Rows</th>
                <th>SHA-256</th>
                <th>Created</th>
                <th />
              </tr>
            }
          >
            {(archives.data ?? []).map((archive) => (
              <tr key={archive.id}>
                <td className="nowrap cell-mono">
                  {archive.period_start ? formatTimestamp(archive.period_start) : "?"} – {archive.period_end ? formatTimestamp(archive.period_end) : "?"}
                </td>
                <td className="cell-mono">{archive.row_count}</td>
                <td className="cell-mono">{archive.sha256 ? `${archive.sha256.slice(0, 16)}…` : "—"}</td>
                <td className="nowrap cell-mono">{archive.created_at ? formatTimestamp(archive.created_at) : "—"}</td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void retentionApi.verify(archive.id)}>
                    Verify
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

function ApiKeysTab() {
  const keys = useApiData(() => siemApi.keys(), []);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState("");
  const [expires, setExpires] = useState("");
  const [created, setCreated] = useState<ApiKeyRecord | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function createKey() {
    setError(null);
    try {
      const record = await siemApi.createKey({
        name: name.trim(),
        scopes: scopes
          .split(",")
          .map((scope) => scope.trim())
          .filter(Boolean),
        expires_in_days: expires ? Number(expires) : undefined,
      });
      setCreated(record);
      setName("");
      setScopes("");
      setExpires("");
      keys.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="section-stack">
      <Card title="Create API key" subtitle="Scoped keys for automation. The secret is shown exactly once.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Scopes (comma separated)</span>
              <input className="input" value={scopes} onChange={(event) => setScopes(event.target.value)} placeholder="alerts:read, hunting:read" />
            </label>
            <label className="field">
              <span className="field-label">Expires in days</span>
              <input className="input" type="number" min={1} value={expires} onChange={(event) => setExpires(event.target.value)} />
            </label>
            <button type="button" className="button button-primary" disabled={!name.trim() || !scopes.trim()} onClick={() => void createKey()}>
              Create key
            </button>
          </div>
          {created?.key ? (
            <div className="banner banner-notice">
              <strong>Copy it now:</strong>
              <pre className="json-preview">{created.key}</pre>
            </div>
          ) : null}
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      <Card title="Keys">
        {(keys.data ?? []).length === 0 ? (
          <EmptyState title="No API keys" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Prefix</th>
                <th>Scopes</th>
                <th>Created</th>
                <th>Last used</th>
                <th />
              </tr>
            }
          >
            {(keys.data ?? []).map((key) => (
              <tr key={key.id}>
                <td>{key.name}</td>
                <td className="cell-mono">{key.prefix}</td>
                <td className="cell-mono">{key.scopes.join(", ")}</td>
                <td className="nowrap cell-mono">{key.created_at ? formatTimestamp(key.created_at) : "—"}</td>
                <td className="nowrap cell-mono">{key.last_used_at ? formatTimestamp(key.last_used_at) : "never"}</td>
                <td className="row-actions">
                  {key.revoked_at ? (
                    <StatusBadge status="revoked" />
                  ) : (
                    <button
                      type="button"
                      className="button button-small button-danger-ghost"
                      onClick={() => void siemApi.revokeKey(key.id).then(keys.refresh)}
                    >
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}

export default function IntegrationsPage() {
  const { isAdmin } = useAuth();
  const [tab, setTab] = useState<TabId>("notifications");
  const visibleTabs = TABS.filter((item) => item.id !== "apikeys" || isAdmin);

  return (
    <div className="page-stack">
      <PageHeader
        title="Integrations"
        description="Connections to the outside world: sending alerts to other systems, linking cases to help-desk tickets, keeping old records, and passwords for automated tools."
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
      {tab === "notifications" ? <NotificationsTab /> : null}
      {tab === "ticketing" ? <TicketingTab /> : null}
      {tab === "siem" ? <SiemTab /> : null}
      {tab === "retention" ? <RetentionTab /> : null}
      {tab === "apikeys" && isAdmin ? <ApiKeysTab /> : null}
    </div>
  );
}
