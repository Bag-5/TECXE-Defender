"use client";

import { useCallback, useState } from "react";

import {
  addIncidentNote,
  createIncident,
  createIncidentReport,
  getIncident,
  getIncidentTimeline,
  listIncidentReports,
  listIncidents,
  exportReport,
  unlinkIncidentAlert,
  updateIncident,
} from "@/lib/api";
import type {
  Incident,
  IncidentAlertLink,
  IncidentDetail,
  IncidentNote,
  IncidentTimeline,
  TechniqueHypothesis,
  TimelineItem,
} from "@/lib/types";
import { useAuth } from "@/lib/auth";
import { formatCount, formatTimestamp } from "@/lib/format";
import { useApiData } from "@/lib/hooks";

import {
  Card,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  Notice,
  PageHeader,
} from "@/components/ui";

function statusTone(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === "open") return "badge-bad";
  if (normalized === "investigating" || normalized === "contained")
    return "badge-warn";
  if (normalized === "resolved" || normalized === "closed") return "badge-ok";
  return "badge-neutral";
}

function canWrite(role: string | undefined): boolean {
  return role === "admin" || role === "analyst";
}

export default function IncidentsPage() {
  const { user } = useAuth();
  const writer = canWrite(user?.role);

  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    Incident[]
  >(
    (signal) =>
      listIncidents({
        limit: 100,
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
      },
      signal),
    [statusFilter, severityFilter],
  );

  const incidents = data ?? [];

  const handleCreate = async (input: {
    title: string;
    summary: string | undefined;
    severity: string;
    alert_ids: string[];
  }) => {
    setCreating(true);
    try {
      const created = await createIncident(input);
      setSelectedId(created.id);
      refresh();
    } catch (caught) {
      console.error(caught);
    } finally {
      setCreating(false);
    }
  };

  const selected = incidents.find((i) => i.id === selectedId) ?? null;

  return (
    <>
      <PageHeader
        title="Incidents"
        description="Cases that group related warnings together, with notes, a timeline of events, and written reports."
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

      {!selected && (
        <>
          <div className="stat-grid">
            <div className="stat-card stat-neutral">
              <span className="stat-label">Total incidents</span>
              <span className="stat-value">
                {formatCount(incidents.length)}
              </span>
            </div>
            <div className="stat-card stat-critical">
              <span className="stat-label">Open</span>
              <span className="stat-value">
                {formatCount(
                  incidents.filter((i) => i.status === "open").length,
                )}
              </span>
            </div>
            <div className="stat-card stat-warn">
              <span className="stat-label">Investigating</span>
              <span className="stat-value">
                {formatCount(
                  incidents.filter((i) => i.status === "investigating").length,
                )}
              </span>
            </div>
          </div>

          <Card
            title="Incident list"
            subtitle={`${formatCount(incidents.length)} incident(s)`}
            actions={
              <div className="toolbar">
                <select
                  className="input input-select"
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value)}
                  aria-label="Filter by status"
                >
                  <option value="">All statuses</option>
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="contained">Contained</option>
                  <option value="resolved">Resolved</option>
                  <option value="closed">Closed</option>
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
              </div>
            }
          >
            {loading && !data ? (
              <LoadingBlock label="Loading incidents" />
            ) : incidents.length === 0 ? (
              <div className="empty-state">
                <p className="empty-title">No incidents</p>
                <p className="empty-body">
                  Create an investigation from the form below or link alerts
                  from the Alerts page.
                </p>
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Created</th>
                      <th>Status</th>
                      <th>Severity</th>
                      <th>Title</th>
                      <th>Alerts</th>
                      <th>Endpoints</th>
                      <th>Open</th>
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.map((incident) => (
                      <tr
                        key={incident.id}
                        onClick={() => setSelectedId(incident.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td className="cell-mono nowrap">
                          {formatTimestamp(incident.created_at)}
                        </td>
                        <td>
                          <span className={`badge ${statusTone(incident.status)}`}>
                            {incident.status}
                          </span>
                        </td>
                        <td>
                          <span className="badge badge-neutral">
                            {incident.severity}
                          </span>
                        </td>
                        <td className="cell-muted">{incident.title}</td>
                        <td className="cell-mono">{incident.alert_count}</td>
                        <td className="cell-mono">
                          {incident.endpoint_ids.length}
                        </td>
                        <td>
                          <button type="button" className="button button-small button-ghost">
                            Open
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          {writer && (
            <Card title="New incident" subtitle="Create an investigation record">
              <div className="form-stack" style={{ maxWidth: 560 }}>
                <div className="field">
                  <label className="field-label">Title</label>
                  <input
                    className="input"
                    id="incident-title"
                    defaultValue=""
                  />
                </div>
                <div className="field">
                  <label className="field-label">Summary</label>
                  <textarea
                    className="input"
                    id="incident-summary"
                    defaultValue=""
                  />
                </div>
                <div className="field">
                  <label className="field-label">Severity</label>
                  <select className="input input-select" id="incident-severity">
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                    <option value="informational">Informational</option>
                  </select>
                </div>
                <button
                  type="button"
                  className="button button-primary"
                  disabled={creating}
                  onClick={() => {
                    const title = (
                      document.getElementById("incident-title") as
                        | HTMLInputElement
                        | null
                    )?.value.trim();
                    const summary = (
                      document.getElementById("incident-summary") as
                        | HTMLTextAreaElement
                        | null
                    )?.value.trim();
                    const severity = (
                      document.getElementById("incident-severity") as
                        | HTMLSelectElement
                        | null
                    )?.value ?? "medium";
                    if (!title) return;
                    void handleCreate({
                      title,
                      summary,
                      severity,
                      alert_ids: [],
                    });
                  }}
                >
                  {creating ? "Creating\u2026" : "Create incident"}
                </button>
              </div>
            </Card>
          )}
        </>
      )}

      {selected && (
        <IncidentDetailPage
          incident={selected}
          writer={writer}
          refresh={refresh}
          onClose={() => setSelectedId(null)}
        />
      )}

      <Notice>
        Incidents are investigation records. Response actions beyond level 1
        require administrator approval and are handled in the Response section.
      </Notice>
    </>
  );
}

function IncidentDetailPage({
  incident,
  writer,
  refresh,
  onClose,
}: {
  incident: Incident;
  writer: boolean;
  refresh: () => void;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");
  const [addingNote, setAddingNote] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [reportTitle, setReportTitle] = useState("");
  const [includeAI, setIncludeAI] = useState(true);
  const [savingId, setSavingId] = useState<string | null>(null);

  const { data, error, loading, refreshing, updatedAt, refresh: refreshDetail } =
    useApiData<IncidentDetail>(
      (signal) => getIncident(incident.id, signal),
      [incident.id],
    );

  const { data: timeline, error: timelineError } = useApiData<
    IncidentTimeline
  >((signal) => getIncidentTimeline(incident.id, signal), [incident.id]);

  const { data: reports } = useApiData(
    (signal) => listIncidentReports(incident.id, signal),
    [incident.id],
  );

  // Fetched detail comes from useApiData (`data`); the local `detail` state
  // holds an optimistic copy after mutations (update/unlink). List rows
  // (Incident) do not include linked alerts or notes, so only the detail
  // response may be used for those collections - never cast the list row.
  const resolved: IncidentDetail | null = detail ?? data;
  const current: Incident = resolved ?? incident;
  const alerts = resolved?.alerts ?? [];
  const notes = resolved?.notes ?? [];

  const handleUpdate = async (patch: {
    title?: string;
    summary?: string;
    status?: string;
    severity?: string;
  }) => {
    setSavingId(current.id);
    try {
      const updated = await updateIncident(current.id, patch);
      setDetail(updated);
      refresh();
    } catch (caught) {
      setDetailError(
        caught instanceof Error ? caught.message : "Update failed.",
      );
    } finally {
      setSavingId(null);
    }
  };

  const handleAddNote = async () => {
    const content = noteText.trim();
    if (!content) return;
    setAddingNote(true);
    try {
      const note = await addIncidentNote(current.id, content);
      setNoteText("");
      setDetail((prev: IncidentDetail | null) =>
        prev ? { ...prev, notes: [...prev.notes, note] } : prev,
      );
      refreshDetail();
    } catch (caught) {
      console.error(caught);
    } finally {
      setAddingNote(false);
    }
  };

  const handleUnlinkAlert = async (alertId: string) => {
    setSavingId(alertId);
    try {
      const updated = await unlinkIncidentAlert(current.id, alertId);
      setDetail(updated);
      refresh();
    } catch (caught) {
      console.error(caught);
    } finally {
      setSavingId(null);
    }
  };

  const handleAnalyze = async () => {
    setAnalyzing(true);
    try {
      const { analyzeIncident } = await import("@/lib/api");
      await analyzeIncident(current.id);
      refreshDetail();
    } catch (caught) {
      console.error(caught);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleGenerateReport = async () => {
    try {
      await createIncidentReport(current.id, {
        title: reportTitle.trim() || undefined,
        include_ai: includeAI,
      });
      setReportTitle("");
      refreshDetail();
    } catch (caught) {
      console.error(caught);
    }
  };

  return (
    <div className="page-stack">
      <div className="toolbar" style={{ marginBottom: 8 }}>
        <button
          type="button"
          className="button button-ghost"
          onClick={onClose}
        >
          {"\u2190 Back to incidents"}
        </button>
        <LastUpdated at={updatedAt} />
        <button
          type="button"
          className="button"
          onClick={refreshDetail}
          disabled={refreshing}
        >
          {refreshing ? "Refreshing\u2026" : "Refresh"}
        </button>
      </div>

      {detailError ? <ErrorBanner message={detailError} /> : null}

      {loading && !detail ? (
        <LoadingBlock label="Loading incident" />
      ) : (
        <>
          <div className="incident-layout">
            <aside className="card">
              <div className="card-body">
                <h2 className="card-title">{current.title}</h2>
                <p className="cell-muted">{current.summary}</p>
                <div className="toolbar" style={{ marginTop: 12 }}>
                  <span className={`badge ${statusTone(current.status)}`}>
                    {current.status}
                  </span>
                  <span className="badge badge-neutral">{current.severity}</span>
                </div>
                <div className="meta-grid" style={{ marginTop: 12 }}>
                  <div className="meta-item">
                    <dt>Alerts</dt>
                    <dd>{current.alert_count}</dd>
                  </div>
                  <div className="meta-item">
                    <dt>Endpoints</dt>
                    <dd>{current.endpoint_ids.length}</dd>
                  </div>
                  <div className="meta-item">
                    <dt>Created</dt>
                    <dd>{formatTimestamp(current.created_at)}</dd>
                  </div>
                  <div className="meta-item">
                    <dt>Updated</dt>
                    <dd>{formatTimestamp(current.updated_at)}</dd>
                  </div>
                </div>
                {writer && (
                  <div className="toolbar" style={{ marginTop: 14 }}>
                    <select
                      className="input input-select"
                      value={current.status}
                      onChange={(event) =>
                        handleUpdate({ status: event.target.value })
                      }
                      disabled={savingId === current.id}
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="contained">Contained</option>
                      <option value="resolved">Resolved</option>
                      <option value="closed">Closed</option>
                    </select>
                    <select
                      className="input input-select"
                      value={current.severity}
                      onChange={(event) =>
                        handleUpdate({ severity: event.target.value })
                      }
                      disabled={savingId === current.id}
                    >
                      <option value="informational">Informational</option>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </div>
                )}
              </div>
            </aside>

            <main className="card">
              <div className="card-body">
                <h3 className="subheading">Linked alerts</h3>
                {alerts.length === 0 ? (
                  <p className="muted-text">
                    No alerts linked to this incident.
                  </p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Title</th>
                          <th>Severity</th>
                          <th>Status</th>
                          <th>Endpoint</th>
                          {writer ? <th>Unlink</th> : null}
                        </tr>
                      </thead>
                      <tbody>
                        {alerts.map((link: IncidentAlertLink) => (
                          <tr key={link.alert_id}>
                            <td className="cell-muted">{link.title}</td>
                            <td>
                              <span className="badge badge-neutral">
                                {link.severity}
                              </span>
                            </td>
                            <td>
                              <span className="badge badge-neutral">
                                {link.status}
                              </span>
                            </td>
                            <td className="cell-mono">
                              {link.endpoint_id.slice(0, 8)}
                            </td>
                            {writer ? (
                              <td className="row-actions">
                                <button
                                  type="button"
                                  className="button button-small button-danger-ghost"
                                  disabled={savingId === link.alert_id}
                                  onClick={() => handleUnlinkAlert(link.alert_id)}
                                >
                                  Unlink
                                </button>
                              </td>
                            ) : null}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {notes.length > 0 && (
                  <>
                    <h3 className="subheading" style={{ marginTop: 18 }}>
                      Investigation notes
                    </h3>
                    {notes.map((note: IncidentNote) => (
                      <div key={note.id} className="note-item">
                        <p>{note.content}</p>
                        <small>
                          {note.author_email} {"\u00b7"} {formatTimestamp(
                            note.created_at,
                          )}
                        </small>
                      </div>
                    ))}
                    {writer && (
                      <div className="note-form" style={{ marginTop: 10 }}>
                        <textarea
                          className="input"
                          value={noteText}
                          onChange={(event) => setNoteText(event.target.value)}
                          placeholder={"Add an investigation note\u2026"}
                          rows={3}
                        />
                        <button
                          type="button"
                          className="button button-small button-primary"
                          disabled={addingNote || !noteText.trim()}
                          onClick={handleAddNote}
                          style={{ marginTop: 8 }}
                        >
                          {addingNote ? "Adding\u2026" : "Add note"}
                        </button>
                      </div>
                    )}
                  </>
                )}

                <h3 className="subheading" style={{ marginTop: 18 }}>
                  Timeline
                </h3>
                {timelineError ? (
                  <ErrorBanner message={timelineError} />
                ) : timeline ? (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Time (UTC)</th>
                          <th>Type</th>
                          <th>Evidence class</th>
                          <th>Summary</th>
                          <th>Reference</th>
                        </tr>
                      </thead>
                      <tbody>
                        {timeline.items.map((item: TimelineItem) => (
                          <tr key={item.ref_id}>
                            <td className="cell-mono nowrap">
                              {formatTimestamp(item.timestamp)}
                            </td>
                            <td className="cell-muted">{item.kind}</td>
                            <td>
                              <span className="badge badge-neutral">
                                {item.evidence_class}
                              </span>
                            </td>
                            <td className="cell-muted">{item.summary}</td>
                            <td className="cell-mono">{item.ref_id}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : null}

                {timeline && timeline.potential_techniques.length > 0 && (
                  <>
                    <h3 className="subheading" style={{ marginTop: 18 }}>
                      Potential techniques
                    </h3>
                    <ul>
                      {timeline.potential_techniques.map((tech: TechniqueHypothesis) => (
                        <li key={tech.technique}>
                          <code>{tech.technique}</code>{" "}
                          <span className="cell-muted">
                            ({tech.basis}, {tech.evidence_class})
                          </span>
                        </li>
                      ))}
                    </ul>
                  </>
                )}

                {current.ai_summary && (
                  <div className="ai-advisory" style={{ marginTop: 18 }}>
                    <h3 className="subheading">AI-assisted findings (advisory)</h3>
                    <p>
                      <span style={{ fontStyle: "italic" }}>
                        Hypotheses require analyst verification.
                      </span>
                    </p>
                    <p>
                      <strong>Summary:</strong>{" "}
                      {String(current.ai_summary.summary ?? "\u2014")}
                    </p>
                    {writer && (
                      <button
                        type="button"
                        className="button button-small button-ghost"
                        disabled={analyzing}
                        onClick={handleAnalyze}
                      >
                        {analyzing ? "Analyzing\u2026" : "Re-run AI analysis"}
                      </button>
                    )}
                  </div>
                )}
                {!current.ai_summary && writer && (
                  <button
                    type="button"
                    className="button button-small button-ghost"
                    disabled={analyzing}
                    onClick={handleAnalyze}
                    style={{ marginTop: 10 }}
                  >
                    {analyzing ? "Analyzing\u2026" : "Analyze with AI"}
                  </button>
                )}

                <h3 className="subheading" style={{ marginTop: 18 }}>
                  Reports
                </h3>
                {writer ? (
                  <div className="toolbar" style={{ marginBottom: 8 }}>
                    <input
                      className="input input-small"
                      value={reportTitle}
                      onChange={(event) => setReportTitle(event.target.value)}
                      placeholder="Report title (optional)"
                    />
                    <label
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: 12,
                        marginLeft: 8,
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={includeAI}
                        onChange={(event) => setIncludeAI(event.target.checked)}
                      />
                      Include AI findings
                    </label>
                    <button
                      type="button"
                      className="button button-small button-primary"
                      onClick={handleGenerateReport}
                    >
                      Generate report
                    </button>
                  </div>
                ) : null}

                {(reports ?? []).length > 0 && (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Version</th>
                          <th>Title</th>
                          <th>Created</th>
                          <th>Download</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(reports ?? []).map((report) => (
                          <tr key={report.id}>
                            <td className="cell-mono">{report.version}</td>
                            <td className="cell-muted">{report.title}</td>
                            <td className="cell-mono nowrap">
                              {formatTimestamp(report.created_at)}
                            </td>
                            <td className="row-actions">
                              <button
                                type="button"
                                className="button button-small button-ghost"
                                onClick={() => void exportReport(report.id, "markdown")}
                              >
                                Markdown
                              </button>
                              <button
                                type="button"
                                className="button button-small button-ghost"
                                onClick={() => void exportReport(report.id, "json")}
                              >
                                JSON
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </main>
          </div>
        </>
      )}
    </div>
  );
}
