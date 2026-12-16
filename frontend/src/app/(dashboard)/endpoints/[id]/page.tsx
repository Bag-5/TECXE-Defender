"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useParams } from "next/navigation";

import {
  ApiError,
  createEnrollmentToken,
  getEndpoint,
  getEndpointEvents,
  revokeEndpoint,
} from "@/lib/api";
import {
  formatCount,
  formatPercent,
  formatTimestamp,
  formatUptime,
} from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import {
  EVENT_CATEGORIES,
  type Endpoint,
  type EnrollmentTokenCreated,
  type EventRecord,
} from "@/lib/types";
import { useAuth } from "@/lib/auth";

import { EventsTable } from "@/components/EventsTable";
import {
  BackLink,
  Card,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

const PASS_VALUES = new Set([
  "ok",
  "pass",
  "passed",
  "available",
  "healthy",
  "ready",
  "supported",
  "running",
  "enabled",
  "true",
]);

function collectorPassed(value: string): boolean {
  return PASS_VALUES.has(value.trim().toLowerCase());
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, value));
}

function Meter({ label, value }: { label: string; value: number }) {
  const percent = clampPercent(value);
  const tone = percent >= 90 ? "critical" : percent >= 75 ? "warning" : "normal";
  return (
    <div className="meter-block">
      <div className="meter-head">
        <span className="meter-label">{label}</span>
        <span className="meter-value">{formatPercent(value)}</span>
      </div>
      <div
        className="meter"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(percent)}
      >
        <span className={`meter-fill meter-${tone}`} style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

function endpointError(caught: unknown, fallback: string): string {
  if (caught instanceof ApiError) {
    if (caught.status === 404) return "Endpoint not found.";
    return caught.message;
  }
  if (caught instanceof Error) return caught.message;
  return fallback;
}

export default function EndpointDetailPage() {
  const params = useParams<{ id: string }>();
  const id = typeof params.id === "string" ? params.id : "";

  const { isAdmin, user } = useAuth();

  const endpointState = useApiData<Endpoint>(
    (signal) => getEndpoint(id, signal),
    [id],
    { intervalMs: 15_000 },
  );

  const [category, setCategory] = useState("");
  const eventsState = useApiData<EventRecord[]>(
    (signal) =>
      getEndpointEvents(
        id,
        { limit: 50, category: category || undefined },
        signal,
      ),
    [id, category],
    { intervalMs: 15_000 },
  );

  /* ----------------------------- Revoke flow ----------------------------- */

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);

  const closeConfirm = useCallback(() => {
    if (revoking) return;
    setConfirmOpen(false);
  }, [revoking]);

  useEffect(() => {
    if (!confirmOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeConfirm();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [confirmOpen, closeConfirm]);

  async function handleRevoke() {
    if (revoking) return;
    setRevoking(true);
    setRevokeError(null);
    try {
      await revokeEndpoint(id);
      setConfirmOpen(false);
      setRevokeNotice("Endpoint revoked. The agent can no longer authenticate.");
      endpointState.refresh();
    } catch (caught) {
      setRevokeError(endpointError(caught, "Unable to revoke endpoint."));
    } finally {
      setRevoking(false);
    }
  }

  /* ------------------------- Enrollment token form ------------------------ */

  const [tokenLabel, setTokenLabel] = useState("");
  const [tokenTtl, setTokenTtl] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<EnrollmentTokenCreated | null>(
    null,
  );
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");

  async function handleCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (tokenBusy) return;

    const label = tokenLabel.trim();
    if (!label) {
      setTokenError("A label is required so the token can be identified later.");
      return;
    }

    let ttl: number | undefined;
    if (tokenTtl.trim() !== "") {
      const parsed = Number(tokenTtl);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        setTokenError("TTL must be a positive whole number of seconds.");
        return;
      }
      ttl = parsed;
    }

    setTokenBusy(true);
    setTokenError(null);
    setCopied("idle");
    try {
      const created = await createEnrollmentToken({
        label,
        ttl_seconds: ttl,
      });
      setCreatedToken(created);
      setTokenLabel("");
      setTokenTtl("");
    } catch (caught) {
      setTokenError(endpointError(caught, "Unable to create enrollment token."));
    } finally {
      setTokenBusy(false);
    }
  }

  async function copyToken() {
    if (!createdToken) return;
    try {
      await navigator.clipboard.writeText(createdToken.token);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  }

  /* -------------------------------- Render ------------------------------- */

  const endpoint = endpointState.data;
  const health = endpoint?.latest_health ?? null;
  const collectors = health ? Object.entries(health.collectors ?? {}) : [];
  const alreadyRevoked = endpoint?.status === "revoked";

  return (
    <>
      <BackLink href="/endpoints">&larr; Back to endpoints</BackLink>

      <PageHeader
        title={endpoint ? endpoint.hostname : "Endpoint detail"}
        description={
          endpoint
            ? `${endpoint.os_name} ${endpoint.os_version} \u00b7 ${endpoint.architecture} \u00b7 agent ${endpoint.agent_version}`
            : "Endpoint metadata, health, events and administrative controls."
        }
        actions={
          <>
            <LastUpdated at={endpointState.updatedAt} />
            <button
              type="button"
              className="button"
              onClick={endpointState.refresh}
              disabled={endpointState.refreshing}
            >
              {endpointState.refreshing ? "Refreshing\u2026" : "Refresh"}
            </button>
          </>
        }
      />

      {endpointState.error ? (
        <ErrorBanner message={endpointState.error} onRetry={endpointState.refresh} />
      ) : null}

      {revokeNotice ? (
        <div className="banner banner-success" role="status">
          {revokeNotice}
        </div>
      ) : null}

      {endpointState.loading && !endpoint ? (
        <LoadingBlock label="Loading endpoint" />
      ) : null}

      {endpoint ? (
        <>
          <div className="detail-grid">
            <Card title="Endpoint metadata">
              <dl className="meta-grid">
                <div className="meta-item">
                  <dt>Status</dt>
                  <dd>
                    <StatusBadge status={endpoint.status} />
                  </dd>
                </div>
                <div className="meta-item">
                  <dt>Endpoint ID</dt>
                  <dd className="cell-mono">{endpoint.id}</dd>
                </div>
                <div className="meta-item">
                  <dt>Hostname</dt>
                  <dd>{endpoint.hostname}</dd>
                </div>
                <div className="meta-item">
                  <dt>Device ID</dt>
                  <dd className="cell-mono">{endpoint.device_id}</dd>
                </div>
                <div className="meta-item">
                  <dt>Operating system</dt>
                  <dd>
                    {endpoint.os_name} {endpoint.os_version}
                  </dd>
                </div>
                <div className="meta-item">
                  <dt>Architecture</dt>
                  <dd>{endpoint.architecture}</dd>
                </div>
                <div className="meta-item">
                  <dt>Agent version</dt>
                  <dd className="cell-mono">{endpoint.agent_version}</dd>
                </div>
                <div className="meta-item">
                  <dt>IP address</dt>
                  <dd className="cell-mono">{endpoint.ip_address}</dd>
                </div>
                <div className="meta-item">
                  <dt>Registered</dt>
                  <dd>{formatTimestamp(endpoint.registered_at)}</dd>
                </div>
                <div className="meta-item">
                  <dt>Last seen</dt>
                  <dd>{formatTimestamp(endpoint.last_seen_at)}</dd>
                </div>
              </dl>
            </Card>

            <Card
              title="Latest health report"
              subtitle={
                health
                  ? `Recorded ${formatTimestamp(health.recorded_at)}`
                  : undefined
              }
            >
              {!health ? (
                <p className="muted-text">
                  No health report has been received from this endpoint yet.
                </p>
              ) : (
                <div className="health-panel">
                  <div className="health-summary">
                    <div className="health-fact">
                      <span className="health-fact-label">Uptime</span>
                      <span className="health-fact-value">
                        {formatUptime(health.uptime_seconds)}
                      </span>
                    </div>
                    <div className="health-fact">
                      <span className="health-fact-label">Agent version</span>
                      <span className="health-fact-value cell-mono">
                        {health.agent_version}
                      </span>
                    </div>
                    <div className="health-fact">
                      <span className="health-fact-label">Queue pending</span>
                      <span className="health-fact-value">
                        {formatCount(health.queue_pending)}
                      </span>
                    </div>
                    <div className="health-fact">
                      <span className="health-fact-label">Queue dropped</span>
                      <span
                        className={`health-fact-value${
                          health.queue_dropped > 0 ? " health-fact-warn" : ""
                        }`}
                      >
                        {formatCount(health.queue_dropped)}
                      </span>
                    </div>
                  </div>

                  <div className="meter-group">
                    <Meter label="CPU usage" value={health.cpu_percent} />
                    <Meter label="Memory usage" value={health.memory_percent} />
                    <Meter label="Disk usage" value={health.disk_percent} />
                  </div>

                  <div className="collectors">
                    <h3 className="subheading">Collectors</h3>
                    {collectors.length === 0 ? (
                      <p className="muted-text">
                        The agent did not report collector capabilities.
                      </p>
                    ) : (
                      <ul className="collector-list">
                        {collectors.map(([name, rawValue]) => {
                          const passed = collectorPassed(String(rawValue));
                          return (
                            <li
                              key={name}
                              className={`collector-item ${
                                passed ? "collector-ok" : "collector-fail"
                              }`}
                            >
                              <span className="collector-name">{name}</span>
                              <span className="collector-state">
                                {String(rawValue)}
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>
                </div>
              )}
            </Card>
          </div>

          <Card
            title="Recent events"
            subtitle="Up to 50 most recent events reported by this endpoint"
            actions={
              <div className="toolbar">
                <LastUpdated at={eventsState.updatedAt} />
                <select
                  className="input input-select"
                  value={category}
                  onChange={(event) => setCategory(event.target.value)}
                  aria-label="Filter events by category"
                >
                  <option value="">All categories</option>
                  {EVENT_CATEGORIES.map((option) => (
                    <option key={option} value={option}>
                      {option}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="button button-small"
                  onClick={eventsState.refresh}
                  disabled={eventsState.refreshing}
                >
                  {eventsState.refreshing ? "Refreshing\u2026" : "Refresh"}
                </button>
              </div>
            }
          >
            {eventsState.error ? (
              <ErrorBanner
                message={eventsState.error}
                onRetry={eventsState.refresh}
              />
            ) : null}
            {eventsState.loading && !eventsState.data ? (
              <LoadingBlock label="Loading endpoint events" />
            ) : (
              <EventsTable
                events={eventsState.data ?? []}
                showEndpoint={false}
                emptyMessage={
                  category
                    ? `No ${category} events have been recorded for this endpoint.`
                    : "No events have been recorded for this endpoint yet."
                }
              />
            )}
          </Card>

          {isAdmin ? (
            <div className="detail-grid admin-grid">
              <Card
                title="Revoke endpoint"
                subtitle="Administrative action"
              >
                {revokeError ? (
                  <div className="banner banner-error" role="alert">
                    {revokeError}
                  </div>
                ) : null}
                {alreadyRevoked ? (
                  <p className="muted-text">
                    This endpoint has already been revoked. Its agent
                    credentials are no longer accepted.
                  </p>
                ) : (
                  <>
                    <p className="body-text">
                      Revoking an endpoint immediately invalidates its agent
                      credentials. The device stops reporting and its events
                      remain available for investigation. This action cannot be
                      undone from the dashboard.
                    </p>
                    <div className="button-row">
                      <button
                        type="button"
                        className="button button-danger"
                        onClick={() => {
                          setRevokeError(null);
                          setConfirmOpen(true);
                        }}
                      >
                        Revoke endpoint
                      </button>
                    </div>
                  </>
                )}
              </Card>

              <Card
                title="Create enrollment token"
                subtitle="Single-use token for enrolling a new agent"
              >
                <form className="form-stack" onSubmit={handleCreateToken} noValidate>
                  <label className="field">
                    <span className="field-label">Label</span>
                    <input
                      className="input"
                      type="text"
                      value={tokenLabel}
                      onChange={(event) => setTokenLabel(event.target.value)}
                      placeholder="e.g. workstation-04 enrolment"
                      disabled={tokenBusy}
                      maxLength={120}
                    />
                  </label>

                  <label className="field">
                    <span className="field-label">
                      TTL in seconds <span className="field-optional">(optional)</span>
                    </span>
                    <input
                      className="input"
                      type="number"
                      min={1}
                      step={1}
                      value={tokenTtl}
                      onChange={(event) => setTokenTtl(event.target.value)}
                      placeholder="Server default"
                      disabled={tokenBusy}
                    />
                  </label>

                  {tokenError ? (
                    <div className="banner banner-error" role="alert">
                      {tokenError}
                    </div>
                  ) : null}

                  <div className="button-row">
                    <button
                      type="submit"
                      className="button button-primary"
                      disabled={tokenBusy}
                    >
                      {tokenBusy ? "Creating\u2026" : "Create enrollment token"}
                    </button>
                  </div>
                </form>

                {createdToken ? (
                  <div className="token-reveal" role="status" aria-live="polite">
                    <div className="token-reveal-head">
                      <strong>Enrollment token created</strong>
                      <span className="badge badge-warn">Shown once</span>
                    </div>
                    <p className="token-reveal-note">
                      Copy this token now. It is displayed only once by the
                      server and cannot be retrieved later.
                    </p>
                    <div className="token-value-row">
                      <code className="token-value">{createdToken.token}</code>
                      <button
                        type="button"
                        className="button button-small"
                        onClick={() => void copyToken()}
                      >
                        {copied === "copied" ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <dl className="token-meta">
                      <div>
                        <dt>Label</dt>
                        <dd>{createdToken.label}</dd>
                      </div>
                      <div>
                        <dt>Expires</dt>
                        <dd>{formatTimestamp(createdToken.expires_at)}</dd>
                      </div>
                      <div>
                        <dt>Token ID</dt>
                        <dd className="cell-mono">{createdToken.id}</dd>
                      </div>
                    </dl>
                    {copied === "failed" ? (
                      <p className="token-reveal-error">
                        Clipboard access was denied. Select the token above and
                        copy it manually.
                      </p>
                    ) : null}
                  </div>
                ) : null}
              </Card>
            </div>
          ) : (
            <Card title="Administrative actions">
              <p className="muted-text">
                Revoking endpoints and creating enrollment tokens requires an
                administrator account. You are signed in as {user?.full_name ?? "an operator"}{" "}
                with the {user?.role ?? "current"} role.
              </p>
            </Card>
          )}
        </>
      ) : null}

      {confirmOpen ? (
        <div
          className="modal-backdrop"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) closeConfirm();
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="revoke-dialog-title"
          >
            <h2 className="modal-title" id="revoke-dialog-title">
              Revoke endpoint?
            </h2>
            <p className="modal-body">
              Endpoint <strong>{endpoint?.hostname}</strong> will be marked as
              revoked and its agent credentials will be rejected. Recorded
              events are kept.
            </p>
            {revokeError ? (
              <div className="banner banner-error" role="alert">
                {revokeError}
              </div>
            ) : null}
            <div className="modal-actions">
              <button
                type="button"
                className="button button-ghost"
                onClick={closeConfirm}
                disabled={revoking}
              >
                Cancel
              </button>
              <button
                type="button"
                className="button button-danger"
                onClick={() => void handleRevoke()}
                disabled={revoking}
              >
                {revoking ? "Revoking\u2026" : "Confirm revoke"}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
