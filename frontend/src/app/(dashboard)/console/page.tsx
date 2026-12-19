"use client";

import { useEffect, useState } from "react";

import { listEndpoints } from "@/lib/api";
import { consoleApi } from "@/lib/enterpriseApi";
import type { ConsoleCommand, ConsoleSession } from "@/lib/enterpriseTypes";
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

interface CommandSpec {
  name?: string;
  description?: string;
  args?: Record<string, { type?: string; required?: boolean; choices?: string[]; max?: number }>;
}

function specsOf(raw: unknown): CommandSpec[] {
  if (Array.isArray(raw)) {
    return raw.map((spec, index) => {
      const item = (spec ?? {}) as CommandSpec;
      return { ...item, name: item.name ?? `command-${index}` };
    });
  }
  if (raw && typeof raw === "object") {
    return Object.entries(raw as Record<string, CommandSpec>).map(([name, spec]) => ({
      ...(spec ?? {}),
      name,
    }));
  }
  return [];
}

export default function ConsolePage() {
  const [endpointId, setEndpointId] = useState("");
  const [reason, setReason] = useState("");
  const [active, setActive] = useState<ConsoleSession | null>(null);
  const [commands, setCommands] = useState<ConsoleCommand[]>([]);
  const [command, setCommand] = useState("process_list");
  const [argValues, setArgValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const endpoints = useApiData((signal) => listEndpoints(signal), []);
  const specs = useApiData(() => consoleApi.commands(), []);
  const sessions = useApiData(() => consoleApi.sessions(), []);

  const commandSpecs = specs.data ? specsOf(specs.data.commands) : [];
  const currentSpec = commandSpecs.find((spec) => spec.name === command);

  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      void consoleApi
        .session(active.id)
        .then((detail) => {
          setCommands(detail.commands ?? []);
          setActive((prev) => (prev ? { ...prev, ...detail, commands: undefined as never } : prev));
        })
        .catch(() => undefined);
    }, 5000);
    return () => window.clearInterval(id);
  }, [active]);

  async function openSession() {
    if (!endpointId || !reason.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const session = await consoleApi.createSession({ endpoint_id: endpointId, reason: reason.trim() });
      setActive(session);
      setCommands([]);
      sessions.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function openExisting(id: string) {
    setBusy(true);
    setError(null);
    try {
      const detail = await consoleApi.session(id);
      setActive(detail);
      setCommands(detail.commands ?? []);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function issue() {
    if (!active) return;
    setBusy(true);
    setError(null);
    try {
      const args: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(argValues)) {
        if (value !== "") args[key] = value;
      }
      const issued = await consoleApi.issue(active.id, { command, args });
      setCommands((prev) => [...prev, issued]);
      setArgValues({});
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function close() {
    if (!active) return;
    setBusy(true);
    try {
      await consoleApi.closeSession(active.id);
      setActive(null);
      setCommands([]);
      sessions.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        title="Live response console"
        description="Look at a computer live, using only safe read-only checks (for example: list running programs). There is no free typing of commands, and everything done here is recorded."
      />

      <Card title="Start a session" subtitle="Sessions are audited and can be closed at any time.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field">
              <span className="field-label">Endpoint</span>
              <select className="input input-select" value={endpointId} onChange={(event) => setEndpointId(event.target.value)}>
                <option value="">Select an endpoint…</option>
                {(endpoints.data ?? []).map((endpoint) => (
                  <option key={endpoint.id} value={endpoint.id}>
                    {endpoint.hostname} ({endpoint.status})
                  </option>
                ))}
              </select>
            </label>
            <label className="field" style={{ flex: 1, minWidth: 260 }}>
              <span className="field-label">Reason</span>
              <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Why is this session needed?" />
            </label>
            <button type="button" className="button button-primary" disabled={busy || !endpointId || !reason.trim()} onClick={() => void openSession()}>
              Open session
            </button>
          </div>
          {error ? <ErrorBanner message={error} /> : null}
        </div>
      </Card>

      {active ? (
        <Card
          title={`Session ${active.id.slice(0, 8)}…`}
          subtitle={`Endpoint ${active.endpoint_id.slice(0, 8)}… · status ${active.status}`}
          actions={
            <button type="button" className="button button-danger-ghost" disabled={busy || active.status !== "open"} onClick={() => void close()}>
              Close session
            </button>
          }
        >
          <div className="form-stack">
            <div className="filter-row">
              <label className="field">
                <span className="field-label">Command</span>
                <select className="input input-select" value={command} onChange={(event) => setCommand(event.target.value)}>
                  {commandSpecs.map((spec, index) => (
                    <option key={`${spec.name}-${index}`} value={spec.name}>
                      {spec.name}
                    </option>
                  ))}
                </select>
              </label>
              {currentSpec?.args
                ? Object.entries(currentSpec.args).map(([argName, argSpec]) => (
                    <label className="field" key={argName}>
                      <span className="field-label">
                        {argName}
                        {argSpec.required ? " *" : ""}
                      </span>
                      {argSpec.choices ? (
                        <select
                          className="input input-select"
                          value={argValues[argName] ?? ""}
                          onChange={(event) => setArgValues((prev) => ({ ...prev, [argName]: event.target.value }))}
                        >
                          <option value="">default</option>
                          {argSpec.choices.map((choice) => (
                            <option key={choice} value={choice}>
                              {choice}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input
                          className="input"
                          value={argValues[argName] ?? ""}
                          onChange={(event) => setArgValues((prev) => ({ ...prev, [argName]: event.target.value }))}
                        />
                      )}
                    </label>
                  ))
                : null}
              <button type="button" className="button button-primary" disabled={busy || active.status !== "open"} onClick={() => void issue()}>
                Run
              </button>
            </div>
            {currentSpec?.description ? <p className="muted-text">{currentSpec.description}</p> : null}

            {commands.length === 0 ? (
              <EmptyState title="No commands yet" />
            ) : (
              <DataTable
                head={
                  <tr>
                    <th>Issued</th>
                    <th>Command</th>
                    <th>Status</th>
                    <th>Output</th>
                  </tr>
                }
              >
                {commands.map((item) => (
                  <tr key={item.id}>
                    <td className="nowrap cell-mono">{formatTimestamp(item.issued_at)}</td>
                    <td className="cell-mono">
                      {item.command}
                      {Object.keys(item.args ?? {}).length > 0 ? ` ${JSON.stringify(item.args)}` : ""}
                    </td>
                    <td>
                      <StatusBadge status={item.status} />
                    </td>
                    <td>
                      <pre className="json-preview">{item.output ?? item.error ?? "—"}</pre>
                    </td>
                  </tr>
                ))}
              </DataTable>
            )}
          </div>
        </Card>
      ) : null}

      <Card title="Recent sessions">
        {sessions.loading ? (
          <LoadingBlock />
        ) : sessions.error ? (
          <ErrorBanner message={sessions.error} onRetry={sessions.refresh} />
        ) : (sessions.data ?? []).length === 0 ? (
          <EmptyState title="No console sessions yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Created</th>
                <th>Endpoint</th>
                <th>Reason</th>
                <th>Status</th>
                <th />
              </tr>
            }
          >
            {(sessions.data ?? []).map((session) => (
              <tr key={session.id}>
                <td className="nowrap cell-mono">{formatTimestamp(session.created_at)}</td>
                <td className="cell-mono">{session.endpoint_id.slice(0, 8)}…</td>
                <td>{session.reason}</td>
                <td>
                  <StatusBadge status={session.status} />
                </td>
                <td className="row-actions">
                  <button type="button" className="button button-small" onClick={() => void openExisting(session.id)}>
                    Open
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
