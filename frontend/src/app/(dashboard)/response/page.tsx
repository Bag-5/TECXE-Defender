"use client";

import { useCallback, useState } from "react";

import {
  createResponseAction,
  decideResponseAction,
  listEndpoints,
  listIncidents,
  listResponseActionTypes,
  listResponseActions,
  listResponsePolicies,
  updateResponsePolicy,
} from "@/lib/api";
import type {
  ResponseAction,
  ResponseActionType,
  ResponsePolicy,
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
  StatusBadge,
} from "@/components/ui";

function levelBadge(level: number): string {
  if (level === 1) return "badge-ok";
  if (level === 2) return "badge-warn";
  return "badge-bad";
}

function levelLabel(level: number): string {
  if (level === 1) return "L1 \u00b7 automatic";
  if (level === 2) return "L2 \u00b7 approval required";
  return "L3 \u00b7 manual only";
}

function statusTone(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === "approved") return "badge-ok";
  if (normalized === "pending_approval") return "badge-warn";
  if (normalized === "rejected" || normalized === "expired") return "badge-bad";
  if (normalized === "manual_required") return "badge-neutral";
  return "badge-neutral";
}

const REQUIRED_PARAMS: Record<string, { label: string; type: "text" | "number" }> = {
  terminate_process: { label: "Process ID (pid)", type: "number" },
  quarantine_file: { label: "File path", type: "text" },
  disable_user_account: { label: "Username", type: "text" },
  block_network_connection: { label: "Remote IP", type: "text" },
  disable_scheduled_task: { label: "Task name", type: "text" },
  disable_service: { label: "Service name", type: "text" },
  delete_system_file: { label: "File path", type: "text" },
};

export default function ResponsePage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const writer = user?.role === "admin" || user?.role === "analyst";

  const [tab, setTab] = useState<"actions" | "policies">("actions");
  const [statusFilter, setStatusFilter] = useState("");
  const [creating, setCreating] = useState(false);
  const [deciding, setDeciding] = useState<string | null>(null);

  const { data: actionTypes, error: typesError, loading: typesLoading } =
    useApiData<ResponseActionType[]>(
      (signal) => listResponseActionTypes(signal),
      [],
    );

  const { data: actions, error: actionsError, refreshing: actionsRefreshing, refresh: refreshActions } =
    useApiData<ResponseAction[]>(
      (signal) => listResponseActions({ limit: 200, status: statusFilter || undefined }, signal),
      [statusFilter],
    );

  const { data: policies, error: policiesError } = useApiData<
    ResponsePolicy[]
  >((signal) => listResponsePolicies(signal), []);

  const [endpoints, setEndpoints] = useState<{ id: string; hostname: string }[]>([]);
  const [incidents, setIncidents] = useState<{ id: string; title: string }[]>([]);

  // Load reference data on mount.
  if (typeof window !== "undefined") {
    void (async () => {
      try {
        const eps = await listEndpoints();
        setEndpoints(eps.map((e) => ({ id: e.id, hostname: e.hostname })));
      } catch {
        // reference data optional
      }
      try {
        const incs = await listIncidents({ limit: 100 });
        setIncidents(incs.map((i) => ({ id: i.id, title: i.title })));
      } catch {
        // reference data optional
      }
    })();
  }

  const filteredActions = (actions ?? []).filter(
    (a) => !statusFilter || a.status === statusFilter,
  );

  const handleCreateAction = async (input: {
    endpoint_id: string;
    action_type: string;
    parameters: Record<string, unknown>;
    incident_id?: string;
    justification: string;
  }) => {
    setCreating(true);
    try {
      await createResponseAction(input);
      refreshActions();
    } catch (caught) {
      console.error(caught);
    } finally {
      setCreating(false);
    }
  };

  const handleDecide = async (
    actionId: string,
    decision: "approve" | "reject",
    reason: string,
  ) => {
    setDeciding(actionId);
    try {
      await decideResponseAction(actionId, { decision, reason });
      refreshActions();
    } catch (caught) {
      console.error(caught);
    } finally {
      setDeciding(null);
    }
  };

  const handleUpdatePolicy = async (
    policy: ResponsePolicy,
    patch: { enabled?: boolean; approval_ttl_seconds?: number },
  ) => {
    try {
      await updateResponsePolicy(policy.action_type, patch);
    } catch (caught) {
      console.error(caught);
    }
  };

  return (
    <>
      <PageHeader
        title="Response"
        description="Actions someone proposed to stop a threat (such as isolating a computer), who approved them, and what actually happened. Nothing runs on a computer from this page alone."
        actions={
          <>
            <LastUpdated at={new Date()} />
          </>
        }
      />

      {typesError ? <ErrorBanner message={typesError} /> : null}
      {actionsError ? <ErrorBanner message={actionsError} /> : null}
      {policiesError ? <ErrorBanner message={policiesError} /> : null}

      <div className="tabs" role="tablist" aria-label="Response sections">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "actions"}
          className={`tab${tab === "actions" ? " active" : ""}`}
          onClick={() => setTab("actions")}
        >
          Actions
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "policies"}
          className={`tab${tab === "policies" ? " active" : ""}`}
          onClick={() => setTab("policies")}
        >
          Policies
        </button>
      </div>

      {tab === "actions" ? (
        <ActionsPanel
          isAdmin={isAdmin}
          writer={writer}
          actionTypes={actionTypes ?? []}
          actions={filteredActions}
          endpoints={endpoints}
          incidents={incidents}
          statusFilter={statusFilter}
          setStatusFilter={setStatusFilter}
          creating={creating}
          deciding={deciding}
          onCreate={handleCreateAction}
          onDecide={handleDecide}
          refreshing={actionsRefreshing}
          refresh={refreshActions}
        />
      ) : (
        <PoliciesPanel
          isAdmin={isAdmin}
          policies={policies ?? []}
          onUpdate={handleUpdatePolicy}
        />
      )}

      <Notice>
        Level 1 actions are recorded as automatic and deferred to the Phase 26
        executor. Level 2 actions require explicit administrator approval within
        the policy TTL. Level 3 actions are manual-only and can never be
        approved or executed through this API.
      </Notice>
    </>
  );
}

function ActionsPanel({
  isAdmin,
  writer,
  actionTypes,
  actions,
  endpoints,
  incidents,
  statusFilter,
  setStatusFilter,
  creating,
  deciding,
  onCreate,
  onDecide,
  refreshing,
  refresh,
}: {
  isAdmin: boolean;
  writer: boolean;
  actionTypes: ResponseActionType[];
  actions: ResponseAction[];
  endpoints: { id: string; hostname: string }[];
  incidents: { id: string; title: string }[];
  statusFilter: string;
  setStatusFilter: (value: string) => void;
  creating: boolean;
  deciding: string | null;
  onCreate: (input: {
    endpoint_id: string;
    action_type: string;
    parameters: Record<string, unknown>;
    incident_id?: string;
    justification: string;
  }) => void;
  onDecide: (
    actionId: string,
    decision: "approve" | "reject",
    reason: string,
  ) => void;
  refreshing: boolean;
  refresh: () => void;
}) {
  const [requestOpen, setRequestOpen] = useState(false);
  const [selectedType, setSelectedType] = useState<ResponseActionType | null>(null);
  const [form, setForm] = useState({
    endpoint_id: "",
    incident_id: "",
    action_type: "",
    parameters: {} as Record<string, unknown>,
    justification: "",
  });
  const [paramValues, setParamValues] = useState<Record<string, string>>({});

  const spec = actionTypes.find((t) => t.action_type === form.action_type);

  return (
    <div className="page-stack">
      <div className="toolbar" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <select
          className="input input-select"
          value={statusFilter}
          onChange={(event) => setStatusFilter(event.target.value)}
          aria-label="Filter actions by status"
        >
          <option value="">All statuses</option>
          <option value="pending_approval">Pending approval</option>
          <option value="approved">Approved</option>
          <option value="rejected">Rejected</option>
          <option value="expired">Expired</option>
          <option value="manual_required">Manual required</option>
        </select>
        <button
          type="button"
          className="button"
          disabled={refreshing}
          onClick={refresh}
        >
          {refreshing ? "Refreshing\u2026" : "Refresh"}
        </button>
        {writer && (
          <button
            type="button"
            className="button button-primary"
            onClick={() => {
              setRequestOpen(true);
              setSelectedType(null);
              setForm({ endpoint_id: "", incident_id: "", action_type: "", parameters: {}, justification: "" });
              setParamValues({});
            }}
          >
            Request action
          </button>
        )}
      </div>

      {actions.length === 0 ? (
        <div className="empty-state">
          <p className="empty-title">No response actions</p>
          <p className="empty-body">
            Requested response actions appear here. Level 1 actions are
            auto-approved; level 2 actions await administrator approval.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Created</th>
                <th>Endpoint</th>
                <th>Action</th>
                <th>Level</th>
                <th>Status</th>
                <th>Parameters</th>
                <th>Decision</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((action) => (
                <tr key={action.id}>
                  <td className="cell-mono nowrap">
                    {formatTimestamp(action.created_at)}
                  </td>
                  <td className="cell-mono">{action.endpoint_id.slice(0, 8)}</td>
                  <td className="cell-muted">{action.action_type}</td>
                  <td>
                    <span className={`badge ${levelBadge(action.response_level)}`}>
                      {levelLabel(action.response_level)}
                    </span>
                  </td>
                  <td>
                    <span className={`badge ${statusTone(action.status)}`}>
                      {action.status.replace(/_/g, " ")}
                    </span>
                  </td>
                  <td className="cell-muted cell-payload" title={JSON.stringify(action.parameters ?? {})}>
                    {JSON.stringify(action.parameters ?? {}).slice(0, 80)}
                  </td>
                  <td>
                    {action.approval ? (
                      <>
                        <div>
                          {action.approval.decision}{" "}
                          <span className="cell-muted">
                            by {action.approval.decided_by_email}
                          </span>
                        </div>
                        <small>
                          {formatTimestamp(action.approval.decided_at)}
                        </small>
                      </>
                    ) : (
                      action.status === "pending_approval" ? (
                        <span className="cell-muted">awaiting approval</span>
                      ) : (
                        "-"
                      )
                    )}
                  </td>
                  <td className="cell-muted">
                    {action.result ? JSON.stringify(action.result).slice(0, 60) : action.failure_reason || "\u2014"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {writer && (
        <div
          className="card"
          style={{
            display: requestOpen ? "block" : "none",
            marginTop: 16,
          }}
        >
          <div className="card-body">
            <h3 className="subheading">Request response action</h3>
            <div className="form-stack" style={{ maxWidth: 640 }}>
              <div className="field">
                <label className="field-label">Endpoint</label>
                <select
                  className="input input-select"
                  value={form.endpoint_id}
                  onChange={(event) =>
                    setForm({ ...form, endpoint_id: event.target.value })
                  }
                >
                  <option value="">Select endpoint</option>
                  {endpoints.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.hostname} ({e.id.slice(0, 8)})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label">Action type</label>
                <select
                  className="input input-select"
                  value={form.action_type}
                  onChange={(event) => {
                    const type = actionTypes.find(
                      (t) => t.action_type === event.target.value,
                    );
                    setSelectedType(type ?? null);
                    setForm({
                      ...form,
                      action_type: event.target.value,
                      parameters: {},
                    });
                    setParamValues({});
                  }}
                >
                  <option value="">Select action type</option>
                  {actionTypes.map((t) => (
                    <option key={t.action_type} value={t.action_type}>
                      {t.name} ({levelLabel(t.response_level)})
                    </option>
                  ))}
                </select>
                {spec && (
                  <p className="field-hint">
                    {spec.description} {"\u00b7"} {levelLabel(spec.response_level)}
                  </p>
                )}
              </div>
              {spec && REQUIRED_PARAMS[spec.action_type] && (
                <div className="field">
                  <label className="field-label">
                    {REQUIRED_PARAMS[spec.action_type].label}
                  </label>
                  <input
                    className="input"
                    type={REQUIRED_PARAMS[spec.action_type].type}
                    value={paramValues[spec.action_type] ?? ""}
                    onChange={(event) =>
                      setParamValues({
                        ...paramValues,
                        [spec.action_type]: event.target.value,
                      })
                    }
                    placeholder="Required"
                  />
                </div>
              )}
              <div className="field">
                <label className="field-label">Incident (optional)</label>
                <select
                  className="input input-select"
                  value={form.incident_id}
                  onChange={(event) =>
                    setForm({ ...form, incident_id: event.target.value })
                  }
                >
                  <option value="">None</option>
                  {incidents.map((i) => (
                    <option key={i.id} value={i.id}>{i.title}</option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label">Justification</label>
                <textarea
                  className="input"
                  value={form.justification}
                  onChange={(event) =>
                    setForm({ ...form, justification: event.target.value })
                  }
                  rows={3}
                  placeholder="Why is this action needed?"
                />
              </div>
              <div className="toolbar" style={{ marginTop: 10 }}>
                <button
                  type="button"
                  className="button button-ghost"
                  onClick={() => setRequestOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="button button-primary"
                  disabled={creating || !form.endpoint_id || !form.action_type}
                  onClick={() => {
                    const parameters: Record<string, unknown> = {};
                    if (spec && REQUIRED_PARAMS[spec.action_type]) {
                      const value = paramValues[spec.action_type];
                      const specParam = REQUIRED_PARAMS[spec.action_type];
                      parameters[specParam.label.toLowerCase().replace(/\s/g, "_")] =
                        specParam.type === "number"
                          ? Number(value)
                          : value;
                    }
                    void onCreate({
                      endpoint_id: form.endpoint_id,
                      action_type: form.action_type,
                      parameters,
                      incident_id: form.incident_id || undefined,
                      justification: form.justification,
                    });
                    setRequestOpen(false);
                  }}
                >
                  {creating ? "Requesting\u2026" : "Request action"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {actions.some(
        (a) =>
          a.status === "pending_approval" &&
          isAdmin &&
          deciding !== a.id,
      ) && writer && (
        <div className="toolbar" style={{ marginTop: 12 }}>
          {actions
            .filter(
              (a) =>
                a.status === "pending_approval" && isAdmin && deciding !== a.id,
            )
            .map((action) => (
              <div
                key={action.id}
                className="approval-controls"
                style={{ border: "1px solid var(--border)", padding: 10, borderRadius: "6px", marginBottom: 8 }}
              >
                <div>
                  <strong>{action.action_type}</strong>{" "}
                  <span className="cell-muted">
                    on {action.endpoint_id.slice(0, 8)} {"\u00b7"} expires{" "}
                    {formatTimestamp(action.approval_expires_at)}
                  </span>
                </div>
                <div className="toolbar" style={{ marginTop: 6 }}>
                  <button
                    type="button"
                    className="button button-small button-primary"
                    disabled={deciding === action.id}
                    onClick={() => {
                      const reason = window.prompt("Approval reason:", "");
                      if (reason === null) return;
                      void onDecide(action.id, "approve", reason);
                    }}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="button button-small button-danger-ghost"
                    disabled={deciding === action.id}
                    onClick={() => {
                      const reason = window.prompt("Rejection reason:", "");
                      if (reason === null) return;
                      void onDecide(action.id, "reject", reason || "rejected by administrator");
                    }}
                  >
                    Reject
                  </button>
                </div>
              </div>
            ))}
        </div>
      )}
    </div>
  );
}

function PoliciesPanel({
  isAdmin,
  policies,
  onUpdate,
}: {
  isAdmin: boolean;
  policies: ResponsePolicy[];
  onUpdate: (
    policy: ResponsePolicy,
    patch: { enabled?: boolean; approval_ttl_seconds?: number },
  ) => void;
}) {
  return (
    <div className="page-stack">
      {!isAdmin && (
        <Notice>
          Policy management is restricted to administrators. Your role can view
          policies but not change them.
        </Notice>
      )}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Action type</th>
              <th>Name</th>
              <th>Level</th>
              <th>Enabled</th>
              <th>Approval TTL</th>
              <th>Description</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {policies.map((policy) => (
              <tr key={policy.action_type}>
                <td className="cell-mono">{policy.action_type}</td>
                <td className="cell-muted">{policy.name}</td>
                <td>
                  <span className={`badge ${levelBadge(policy.response_level)}`}>
                    {levelLabel(policy.response_level)}
                  </span>
                </td>
                <td>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: isAdmin ? "pointer" : "default" }}>
                    <input
                      type="checkbox"
                      checked={policy.enabled}
                      disabled={!isAdmin}
                      onChange={() =>
                        isAdmin &&
                        void onUpdate(policy, { enabled: !policy.enabled })
                      }
                    />
                    {policy.enabled ? "enabled" : "disabled"}
                  </label>
                </td>
                <td>
                  {policy.response_level === 2 && isAdmin ? (
                    <input
                      className="input input-small ttl-field"
                      type="number"
                      value={policy.approval_ttl_seconds}
                      onChange={(event) => {
                        const value = Number(event.target.value);
                        if (Number.isFinite(value)) {
                          void onUpdate(policy, {
                            approval_ttl_seconds: value,
                          });
                        }
                      }}
                    />
                  ) : (
                    <span className="cell-muted">
                      {policy.approval_ttl_seconds}s
                    </span>
                  )}
                </td>
                <td className="cell-muted">{policy.description}</td>
                <td className="cell-mono nowrap">
                  {formatTimestamp(policy.updated_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted-text">
        Enabling/disabling a policy gates whether that action type can be
        requested. Approval TTL applies only to level 2 actions and sets how
        long an administrator has to decide before the request expires.
      </p>
    </div>
  );
}
