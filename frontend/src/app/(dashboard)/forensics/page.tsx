"use client";

import { useState } from "react";

import { listEndpoints, listIncidents } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { forensicsApi } from "@/lib/enterpriseApi";
import type { ForensicCollection } from "@/lib/enterpriseTypes";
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

export default function ForensicsPage() {
  const { isAdmin } = useAuth();
  const [endpointId, setEndpointId] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [reason, setReason] = useState("");
  const [artifacts, setArtifacts] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<ForensicCollection | null>(null);

  const endpoints = useApiData((signal) => listEndpoints(signal), []);
  const incidents = useApiData((signal) => listIncidents({ limit: 200 }, signal), []);
  const types = useApiData(() => forensicsApi.types(), []);
  const collections = useApiData(() => forensicsApi.list({ limit: 100 }), []);

  const availableArtifacts = Array.isArray(types.data?.artifacts) ? types.data.artifacts : Object.keys(types.data?.artifacts ?? {});

  function toggleArtifact(name: string) {
    setArtifacts((prev) => (prev.includes(name) ? prev.filter((item) => item !== name) : [...prev, name]));
  }

  async function requestCollection() {
    if (!endpointId || !reason.trim() || artifacts.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const created = await forensicsApi.create({
        endpoint_id: endpointId,
        incident_id: incidentId || undefined,
        artifacts,
        reason: reason.trim(),
      });
      setDetail(created);
      setReason("");
      setArtifacts([]);
      collections.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function decide(id: string, approve: boolean) {
    setBusy(true);
    setError(null);
    try {
      const updated = await forensicsApi.decide(id, {
        approve,
        reason: approve ? "Approved from the console." : "Denied from the console.",
      });
      setDetail(updated);
      collections.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function openDetail(id: string) {
    setError(null);
    try {
      setDetail(await forensicsApi.get(id));
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        title="Forensics"
        description="Collect specific evidence files from a computer (for example its program list). Nothing is collected until an administrator approves, and every file is sealed with a fingerprint so it cannot be tampered with."
      />

      <Card title="Request a collection" subtitle="Requires approval before the agent executes anything.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Endpoint</span>
              <select className="input input-select" value={endpointId} onChange={(event) => setEndpointId(event.target.value)}>
                <option value="">Select…</option>
                {(endpoints.data ?? []).map((endpoint) => (
                  <option key={endpoint.id} value={endpoint.id}>
                    {endpoint.hostname}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">Incident (optional)</span>
              <select className="input input-select" value={incidentId} onChange={(event) => setIncidentId(event.target.value)}>
                <option value="">None</option>
                {(incidents.data ?? []).map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    {incident.title}
                  </option>
                ))}
              </select>
            </label>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>
              <span className="field-label">Reason</span>
              <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} />
            </label>
          </div>
          <div>
            <p className="field-label">Artifacts</p>
            <div className="button-row">
              {availableArtifacts.map((name) => (
                <button
                  key={name}
                  type="button"
                  className={`button button-small ${artifacts.includes(name) ? "button-primary" : ""}`}
                  onClick={() => toggleArtifact(name)}
                >
                  {name}
                </button>
              ))}
            </div>
            <p className="field-hint">
              Max {types.data?.max_per_collection ?? "?"} artifacts per collection.
            </p>
          </div>
          <button
            type="button"
            className="button button-primary"
            disabled={busy || !endpointId || !reason.trim() || artifacts.length === 0}
            onClick={() => void requestCollection()}
          >
            Request collection
          </button>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      {detail ? (
        <Card
          title={`Collection ${detail.id.slice(0, 8)}…`}
          subtitle={`Status ${detail.status} · endpoint ${detail.endpoint_id.slice(0, 8)}…`}
          actions={
            detail.status === "pending" && isAdmin ? (
              <div className="button-row">
                <button type="button" className="button button-primary button-small" disabled={busy} onClick={() => void decide(detail.id, true)}>
                  Approve
                </button>
                <button type="button" className="button button-danger-ghost button-small" disabled={busy} onClick={() => void decide(detail.id, false)}>
                  Deny
                </button>
              </div>
            ) : null
          }
        >
          <div className="form-stack">
            <p className="muted-text">
              Requested artifacts: {(detail.artifacts_requested ?? detail.artifacts ?? []).join(", ") || "—"}
            </p>
            {(detail.artifacts_detail ?? detail.artifacts ?? []).length > 0 ? (
              <DataTable
                head={
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Size</th>
                    <th>SHA-256</th>
                  </tr>
                }
              >
                {(detail.artifacts_detail ?? []).map((artifact) => (
                  <tr key={artifact.id}>
                    <td>{artifact.name}</td>
                    <td>{artifact.artifact_type}</td>
                    <td className="cell-mono">{artifact.size_bytes.toLocaleString()} B</td>
                    <td className="cell-mono">{artifact.sha256.slice(0, 24)}…</td>
                  </tr>
                ))}
              </DataTable>
            ) : (
              <EmptyState title="No artifacts collected yet" />
            )}
          </div>
        </Card>
      ) : null}

      <Card title="Collections">
        {collections.loading ? (
          <LoadingBlock />
        ) : collections.error ? (
          <ErrorBanner message={collections.error} onRetry={collections.refresh} />
        ) : (collections.data ?? []).length === 0 ? (
          <EmptyState title="No collections yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Created</th>
                <th>Endpoint</th>
                <th>Artifacts</th>
                <th>Status</th>
                <th />
              </tr>
            }
          >
            {(collections.data ?? []).map((row) => (
              <tr key={row.id}>
                <td className="nowrap cell-mono">{formatTimestamp(row.created_at)}</td>
                <td className="cell-mono">{row.endpoint_id.slice(0, 8)}…</td>
                <td>{(row.artifacts_requested ?? []).join(", ")}</td>
                <td>
                  <StatusBadge status={row.status} />
                </td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void openDetail(row.id)}>
                    View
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
