"use client";

import { useCallback, useState } from "react";

import { listAlerts, updateAlert, analyzeAlert } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatCount, formatTimestamp } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import type { Alert, Role } from "@/lib/types";

import {
  Card,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  Notice,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

type Severity = "informational" | "low" | "medium" | "high" | "critical";

const SEVERITY_TONES: Record<Severity, string> = {
  informational: "badge-neutral",
  low: "badge-neutral",
  medium: "badge-warn",
  high: "badge-bad",
  critical: "badge-bad",
};

function severityTone(severity: string): string {
  const key = (severity.toLowerCase() as Severity) ?? "informational";
  return SEVERITY_TONES[key] ?? "badge-neutral";
}

function statusTone(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === "new") return "badge-bad";
  if (normalized === "acknowledged" || normalized === "investigating")
    return "badge-warn";
  if (normalized === "resolved" || normalized === "false_positive")
    return "badge-ok";
  return "badge-neutral";
}

export default function AlertsPage() {
  const { user } = useAuth();
  const canWrite =
    user?.role === "admin" || user?.role === "analyst";

  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [saving, setSaving] = useState<string | null>(null);

  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    Alert[]
  >(
    (signal) =>
      listAlerts({
        limit: 200,
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        category: categoryFilter || undefined,
      },
      signal),
    [statusFilter, severityFilter, categoryFilter],
  );

  const alerts = data ?? [];

  const counts: Record<string, number> = {};
  for (const alert of alerts) {
    counts[alert.severity] = (counts[alert.severity] ?? 0) + 1;
  }

  const handleStatusChange = useCallback(
    async (alert: Alert, nextStatus: string) => {
      setSaving(alert.id);
      try {
        const updated = await updateAlert(alert.id, { status: nextStatus });
        setSelectedAlert(updated);
        refresh();
      } catch (caught) {
        console.error(caught);
      } finally {
        setSaving(null);
      }
    },
    [refresh],
  );

  const handleAnalyze = useCallback(async () => {
    if (!selectedAlert) return;
    setSaving(selectedAlert.id);
    try {
      await analyzeAlert(selectedAlert.id);
      setSelectedAlert(null);
      refresh();
    } catch (caught) {
      console.error(caught);
    } finally {
      setSaving(null);
    }
  }, [selectedAlert, refresh]);

  const selected = selectedAlert;

  return (
    <>
      <PageHeader
        title="Alerts"
        description="Warnings raised by fixed security rules watching the activity reports. The AI helper can explain a warning, but it never creates or removes one."
        actions={
          <>
            <LastUpdated at={updatedAt} />
            <button
              type="button"
              className="button"
              onClick={refresh}
              disabled={refreshing}
            >
              {refreshing ? "Refreshing\u2026" : "Refresh"}
            </button>
          </>
        }
      />

      {error ? <ErrorBanner message={error} onRetry={refresh} /> : null}

      <div className="stat-grid">
        <div className="stat-card stat-neutral">
          <span className="stat-label">Total alerts</span>
          <span className="stat-value">{formatCount(alerts.length)}</span>
        </div>
        <div className="stat-card stat-critical">
          <span className="stat-label">New</span>
          <span className="stat-value">{formatCount(counts["new"] ?? 0)}</span>
        </div>
        <div className="stat-card stat-critical">
          <span className="stat-label">High / critical</span>
          <span className="stat-value">
            {formatCount((counts["high"] ?? 0) + (counts["critical"] ?? 0))}
          </span>
        </div>
        <div className="stat-card stat-positive">
          <span className="stat-label">Resolved</span>
          <span className="stat-value">{formatCount(counts["resolved"] ?? 0)}</span>
        </div>
      </div>

      <Card
        title="Alert stream"
        subtitle={`${formatCount(alerts.length)} alert(s) matching the current filters`}
        actions={
          <div className="toolbar">
            <select
              className="input input-select input-search"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
              aria-label="Filter by status"
            >
              <option value="">All statuses</option>
              <option value="new">New</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False positive</option>
            </select>
            <select
              className="input input-select"
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value)}
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              <option value="informational">Informational</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
            <select
              className="input input-select"
              value={categoryFilter}
              onChange={(event) => setCategoryFilter(event.target.value)}
              aria-label="Filter by category"
            >
              <option value="">All categories</option>
              <option value="process">Process</option>
              <option value="file">File</option>
              <option value="network">Network</option>
              <option value="account">Account</option>
              <option value="system">System</option>
            </select>
          </div>
        }
      >
        {loading && !data ? (
          <LoadingBlock label="Loading alerts" />
        ) : alerts.length === 0 ? (
          <div className="empty-state">
            <p className="empty-title">No alerts</p>
            <p className="empty-body">
              No detection-derived alerts match the current filters.
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Occurred</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Title</th>
                  <th>Rule</th>
                  <th>Category</th>
                  <th>Confidence</th>
                  {canWrite ? <th>Actions</th> : null}
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td className="cell-mono nowrap">
                      {formatTimestamp(alert.created_at)}
                    </td>
                    <td>
                      <span className={`badge ${severityTone(alert.severity)}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${statusTone(alert.status)}`}>
                        {alert.status}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="table-link"
                        onClick={() =>
                          setSelectedAlert(
                            selected?.id === alert.id ? null : alert,
                          )
                        }
                      >
                        {alert.title}
                      </button>
                    </td>
                    <td className="cell-mono">{alert.rule_id}</td>
                    <td className="cell-muted">{alert.category}</td>
                    <td className="cell-mono">{alert.confidence}%</td>
                    {canWrite ? (
                      <td className="row-actions">
                        {alert.status === "new" ? (
                          <button
                            type="button"
                            className="button button-small button-ghost"
                            disabled={saving === alert.id}
                            onClick={() =>
                              handleStatusChange(alert, "acknowledged")
                            }
                          >
                            Acknowledge
                          </button>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <AlertDetail
          alert={selected}
          canWrite={canWrite}
          saving={saving === selected.id}
          onStatusChange={(next) => handleStatusChange(selected, next)}
          onAnalyze={handleAnalyze}
          onClose={() => setSelectedAlert(null)}
        />
      )}

      <Notice>
        AI analysis is advisory. Deterministic detections and raw events remain
        the authoritative evidence; AI output is labelled as a hypothesis and
        never executes actions.
      </Notice>
    </>
  );
}

function AlertDetail({
  alert,
  canWrite,
  saving,
  onStatusChange,
  onAnalyze,
  onClose,
}: {
  alert: Alert;
  canWrite: boolean;
  saving: boolean;
  onStatusChange: (next: string) => void;
  onAnalyze: () => void;
  onClose: () => void;
}) {
  const statusOptions: string[] = [
    "new",
    "acknowledged",
    "investigating",
    "resolved",
    "false_positive",
  ];

  return (
    <Card
      title={`Alert detail — ${alert.title}`}
      subtitle={`Rule ${alert.rule_id} \u00b7 ${alert.severity} \u00b7 confidence ${alert.confidence}%`}
      actions={
        <button
          type="button"
          className="button button-ghost"
          onClick={onClose}
        >
          Close
        </button>
      }
    >
      <dl className="meta-grid">
        <div className="meta-item">
          <dt>Status</dt>
          <dd>
            <span className={`badge ${statusTone(alert.status)}`}>
              {alert.status}
            </span>
          </dd>
        </div>
        <div className="meta-item">
          <dt>Endpoint</dt>
          <dd className="cell-mono">{alert.endpoint_id.slice(0, 8)}</dd>
        </div>
        <div className="meta-item">
          <dt>Rule ID</dt>
          <dd className="cell-mono">{alert.rule_id}</dd>
        </div>
        <div className="meta-item">
          <dt>Category</dt>
          <dd>{alert.category}</dd>
        </div>
        <div className="meta-item">
          <dt>Confidence</dt>
          <dd>{alert.confidence}%</dd>
        </div>
        <div className="meta-item">
          <dt>Created</dt>
          <dd>{formatTimestamp(alert.created_at)}</dd>
        </div>
        <div className="meta-item">
          <dt>Recommended action</dt>
          <dd>{alert.recommended_action}</dd>
        </div>
        {alert.acknowledged_at && (
          <div className="meta-item">
            <dt>Acknowledged</dt>
            <dd>{formatTimestamp(alert.acknowledged_at)}</dd>
          </div>
        )}
      </dl>

      <div className="field" style={{ marginTop: 16 }}>
        <label className="field-label">Description</label>
        <p className="body-text">{alert.description}</p>
      </div>

      {alert.event_ids && alert.event_ids.length > 0 && (
        <div className="field" style={{ marginTop: 12 }}>
          <label className="field-label">Evidence event references</label>
          <p className="body-text cell-mono">
            {alert.event_ids.join("  \u00b7  ")}
          </p>
        </div>
      )}

      {alert.techniques && alert.techniques.length > 0 && (
        <div className="field" style={{ marginTop: 12 }}>
          <label className="field-label">Techniques</label>
          <p className="body-text">
            {(alert.techniques as unknown[]).map((t: unknown) =>
              String(t),
            ).join("  \u00b7  ")}
          </p>
        </div>
      )}

      <div className="field" style={{ marginTop: 16 }}>
        <label className="field-label">Evidence (raw)</label>
        <pre className="json-preview" style={{ maxHeight: 300 }}>
          {JSON.stringify(alert.evidence ?? {}, null, 2)}
        </pre>
      </div>

      {canWrite && (
        <div className="toolbar" style={{ marginTop: 16 }}>
          {statusOptions.map((next) => {
            const active = next === alert.status;
            return (
              <button
                key={next}
                type="button"
                className={`button button-small ${
                  active ? "button-ghost" : "button-primary"
                } ${active ? "opacity-50" : ""}`}
                disabled={active || saving}
                onClick={() => onStatusChange(next)}
              >
                {next.charAt(0).toUpperCase() + next.slice(1)}
              </button>
            );
          })}
          <button
            type="button"
            className="button button-small button-ghost"
            style={{ marginLeft: "auto" }}
            disabled={saving}
            onClick={onAnalyze}
          >
            Analyze with AI
          </button>
        </div>
      )}

      {alert.ai_analysis && (
        <div className="ai-advisory" style={{ marginTop: 16 }}>
          <h3 className="subheading">
            AI-assisted analysis (advisory hypothesis)
          </h3>
          <p>
            <strong>Model:</strong> {alert.ai_model ?? "unknown"} {"\u00b7"}{" "}
            <span style={{ fontStyle: "italic" }}>
              Hypotheses require analyst verification.
            </span>
          </p>
          {(alert.ai_analysis?.summary as string) && (
            <p>
              <strong>Summary:</strong> {String(alert.ai_analysis.summary)}
            </p>
          )}
          {(alert.ai_analysis?.what_happened as string) && (
            <p>
              <strong>What happened:</strong>{" "}
              {String(alert.ai_analysis.what_happened)}
            </p>
          )}
          {(alert.ai_analysis?.why_detected as string) && (
            <p>
              <strong>Why detected:</strong> {String(
                alert.ai_analysis.why_detected,
              )}
            </p>
          )}
          {Array.isArray(alert.ai_analysis.possible_risks) &&
            alert.ai_analysis.possible_risks.length > 0 && (
              <>
                <p><strong>Possible risks:</strong></p>
                <ul>
                  {(alert.ai_analysis.possible_risks as unknown[]).map(
                    (risk: unknown, index: number) => (
                      <li key={index}>{String(risk)}</li>
                    ),
                  )}
                </ul>
              </>
            )}
          {Array.isArray(alert.ai_analysis.investigation_steps) &&
            alert.ai_analysis.investigation_steps.length > 0 && (
              <>
                <p><strong>Suggested investigation steps:</strong></p>
                <ul>
                  {(alert.ai_analysis.investigation_steps as unknown[]).map(
                    (step: unknown, index: number) => (
                      <li key={index}>{String(step)}</li>
                    ),
                  )}
                </ul>
              </>
            )}
          {Array.isArray(alert.ai_analysis.assumptions) &&
            alert.ai_analysis.assumptions.length > 0 && (
              <>
                <p><strong>Assumptions (unverified):</strong></p>
                <ul>
                  {(alert.ai_analysis.assumptions as unknown[]).map(
                    (assumption: unknown, index: number) => (
                      <li key={index}>{String(assumption)}</li>
                    ),
                  )}
                </ul>
              </>
            )}
        </div>
      )}
    </Card>
  );
}
