"use client";

import { useState } from "react";

import { listAlerts, listIncidents } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { playbooksApi } from "@/lib/enterpriseApi";
import type { Playbook, PlaybookRun } from "@/lib/enterpriseTypes";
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

const DEFAULT_DEFINITION = JSON.stringify(
  {
    steps: [
      { id: "enrich", type: "enrich_alert", label: "Enrich alert from evidence" },
      { id: "isolate", type: "isolate_endpoint", label: "Isolate endpoint", requires_approval: true },
      { id: "notify", type: "notify", label: "Notify on-call", channel_ids: [] },
    ],
  },
  null,
  2,
);

export default function PlaybooksPage() {
  const { isAdmin } = useAuth();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [definition, setDefinition] = useState(DEFAULT_DEFINITION);
  const [runPlaybook, setRunPlaybook] = useState<Playbook | null>(null);
  const [mode, setMode] = useState<"dry_run" | "live">("dry_run");
  const [incidentId, setIncidentId] = useState("");
  const [alertId, setAlertId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<PlaybookRun | null>(null);

  const playbooks = useApiData(() => playbooksApi.list(), []);
  const runs = useApiData(() => playbooksApi.runs(), []);
  const incidents = useApiData((signal) => listIncidents({ limit: 200 }, signal), []);
  const alerts = useApiData((signal) => listAlerts({ limit: 200 }, signal), []);

  async function create() {
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(definition) as Record<string, unknown>;
      } catch {
        throw new Error("Definition must be valid JSON.");
      }
      await playbooksApi.create({ name: name.trim(), description: description.trim(), definition: parsed });
      setName("");
      setDescription("");
      playbooks.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function setStatus(id: string, status: string) {
    setBusy(true);
    try {
      await playbooksApi.setStatus(id, status);
      playbooks.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function run() {
    if (!runPlaybook) return;
    setBusy(true);
    setError(null);
    try {
      const created = await playbooksApi.run(runPlaybook.id, {
        mode,
        incident_id: incidentId || undefined,
        alert_id: alertId || undefined,
      });
      setLastRun(created);
      runs.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function approve(runId: string) {
    setBusy(true);
    try {
      setLastRun(await playbooksApi.approve(runId));
      runs.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        title="SOAR playbooks"
        description="Step-by-step response plans that a computer can follow automatically. Dangerous steps always stop and wait for a person to approve, and you can test a plan first without changing anything."
      />

      <Card title="New playbook">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Name</span>
              <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Description</span>
              <input className="input" value={description} onChange={(event) => setDescription(event.target.value)} />
            </label>
          </div>
          <label className="field">
            <span className="field-label">Definition (JSON)</span>
            <textarea className="input" rows={10} value={definition} onChange={(event) => setDefinition(event.target.value)} spellCheck={false} />
          </label>
          <button type="button" className="button button-primary" disabled={busy || !name.trim()} onClick={() => void create()}>
            Create playbook
          </button>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      <Card title="Playbooks">
        {playbooks.loading ? (
          <LoadingBlock />
        ) : playbooks.error ? (
          <ErrorBanner message={playbooks.error} onRetry={playbooks.refresh} />
        ) : (playbooks.data ?? []).length === 0 ? (
          <EmptyState title="No playbooks yet" />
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
            {(playbooks.data ?? []).map((playbook) => (
              <tr key={playbook.id}>
                <td>{playbook.name}</td>
                <td>
                  <StatusBadge status={playbook.status} />
                </td>
                <td className="cell-mono">{playbook.version}</td>
                <td className="nowrap cell-mono">{playbook.updated_at ? formatTimestamp(playbook.updated_at) : "—"}</td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => setRunPlaybook(playbook)}>
                    Run
                  </button>
                  <button
                    type="button"
                    className="button button-small"
                    disabled={busy}
                    onClick={() => void setStatus(playbook.id, playbook.status === "active" ? "disabled" : "active")}
                  >
                    {playbook.status === "active" ? "Disable" : "Enable"}
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>

      {runPlaybook ? (
        <Card title={`Run “${runPlaybook.name}”`} subtitle="Dry-run simulates every step without touching endpoints.">
          <div className="form-stack">
            <div className="filter-row">
              <label className="field">
                <span className="field-label">Mode</span>
                <select className="input input-select" value={mode} onChange={(event) => setMode(event.target.value as "dry_run" | "live")}>
                  <option value="dry_run">Dry run</option>
                  <option value="live">Live</option>
                </select>
              </label>
              <label className="field">
                <span className="field-label">Incident</span>
                <select className="input input-select" value={incidentId} onChange={(event) => setIncidentId(event.target.value)}>
                  <option value="">None</option>
                  {(incidents.data ?? []).map((incident) => (
                    <option key={incident.id} value={incident.id}>
                      {incident.title}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span className="field-label">Alert</span>
                <select className="input input-select" value={alertId} onChange={(event) => setAlertId(event.target.value)}>
                  <option value="">None</option>
                  {(alerts.data ?? []).map((alert) => (
                    <option key={alert.id} value={alert.id}>
                      {alert.title}
                    </option>
                  ))}
                </select>
              </label>
              <button type="button" className="button button-primary" disabled={busy} onClick={() => void run()}>
                Start run
              </button>
            </div>
            {lastRun ? (
              <div className="banner banner-notice">
                <div>
                  <strong>Run {lastRun.id.slice(0, 8)}…</strong> · <StatusBadge status={lastRun.status} /> · mode {lastRun.mode}
                  {lastRun.error ? <p className="muted-text">{lastRun.error}</p> : null}
                </div>
                {lastRun.status === "awaiting_approval" && isAdmin ? (
                  <button type="button" className="button button-primary button-small" disabled={busy} onClick={() => void approve(lastRun.id)}>
                    Approve next step
                  </button>
                ) : null}
              </div>
            ) : null}
          </div>
        </Card>
      ) : null}

      <Card title="Runs">
        {runs.loading ? (
          <LoadingBlock />
        ) : (runs.data ?? []).length === 0 ? (
          <EmptyState title="No runs yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Started</th>
                <th>Playbook</th>
                <th>Mode</th>
                <th>Status</th>
                <th>Error</th>
                <th />
              </tr>
            }
          >
            {(runs.data ?? []).map((row) => (
              <tr key={row.id}>
                <td className="nowrap cell-mono">{formatTimestamp(row.created_at)}</td>
                <td className="cell-mono">{row.playbook_id.slice(0, 8)}…</td>
                <td>{row.mode}</td>
                <td>
                  <StatusBadge status={row.status} />
                </td>
                <td className="cell-sub">{row.error ?? ""}</td>
                <td className="row-actions">
                  {row.status === "awaiting_approval" && isAdmin ? (
                    <button type="button" className="button button-small button-primary" disabled={busy} onClick={() => void approve(row.id)}>
                      Approve
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}
