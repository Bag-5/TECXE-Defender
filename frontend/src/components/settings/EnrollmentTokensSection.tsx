"use client";

import { useState } from "react";
import type { FormEvent } from "react";

import {
  createEnrollmentToken,
  listEnrollmentTokens,
  revokeEnrollmentToken,
} from "@/lib/api";
import { formatDuration, formatTimestamp } from "@/lib/format";
import { errorMessage, useApiData } from "@/lib/hooks";
import type { EnrollmentToken, EnrollmentTokenCreated } from "@/lib/types";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
} from "../ui";

type TokenState = "active" | "used" | "revoked" | "expired";

function tokenState(token: EnrollmentToken): TokenState {
  if (token.revoked_at) return "revoked";
  if (token.used_at) return "used";
  const expires = new Date(token.expires_at).getTime();
  if (!Number.isNaN(expires) && expires <= Date.now()) return "expired";
  return "active";
}

const STATE_CLASS: Record<TokenState, string> = {
  active: "badge-ok",
  used: "badge-neutral",
  revoked: "badge-bad",
  expired: "badge-warn",
};

export function EnrollmentTokensSection() {
  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    EnrollmentToken[]
  >((signal) => listEnrollmentTokens(signal), []);

  const tokens = data ?? [];

  const [label, setLabel] = useState("");
  const [ttl, setTtl] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [created, setCreated] = useState<EnrollmentTokenCreated | null>(null);
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");

  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;

    const trimmedLabel = label.trim();
    if (!trimmedLabel) {
      setCreateError("A label is required.");
      return;
    }

    let ttlSeconds: number | undefined;
    if (ttl.trim() !== "") {
      const parsed = Number(ttl);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        setCreateError("TTL must be a positive whole number of seconds.");
        return;
      }
      ttlSeconds = parsed;
    }

    setCreating(true);
    setCreateError(null);
    setCopied("idle");
    try {
      const token = await createEnrollmentToken({
        label: trimmedLabel,
        ttl_seconds: ttlSeconds,
      });
      setCreated(token);
      setLabel("");
      setTtl("");
      refresh();
    } catch (caught) {
      setCreateError(errorMessage(caught));
    } finally {
      setCreating(false);
    }
  }

  async function handleCopy() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.token);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  }

  async function handleRevoke(token: EnrollmentToken) {
    if (busyId) return;
    setBusyId(token.id);
    setActionError(null);
    try {
      await revokeEnrollmentToken(token.id);
      refresh();
    } catch (caught) {
      setActionError(errorMessage(caught));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="section-stack">
      <Card
        title="Enrollment tokens"
        subtitle={`Single-use agent enrollment credentials \u00b7 updated ${formatTimestamp(
          updatedAt ? updatedAt.toISOString() : null,
        )}`}
        actions={
          <button
            type="button"
            className="button button-small"
            onClick={refresh}
            disabled={refreshing}
          >
            {refreshing ? "Refreshing\u2026" : "Refresh"}
          </button>
        }
      >
        {error ? <ErrorBanner message={error} onRetry={refresh} /> : null}
        {actionError ? (
          <div className="banner banner-error" role="alert">
            {actionError}
          </div>
        ) : null}

        {loading && !data ? (
          <LoadingBlock label="Loading enrollment tokens" />
        ) : tokens.length === 0 ? (
          <EmptyState title="No enrollment tokens">
            Create a token below to enrol a new endpoint agent.
          </EmptyState>
        ) : (
          <DataTable
            head={
              <tr>
                <th>Label</th>
                <th>State</th>
                <th>Created</th>
                <th>Expires</th>
                <th>Used</th>
                <th>Revoked</th>
                <th>Actions</th>
              </tr>
            }
          >
            {tokens.map((token) => {
              const state = tokenState(token);
              const busy = busyId === token.id;
              return (
                <tr key={token.id}>
                  <td>{token.label}</td>
                  <td>
                    <span className={`badge ${STATE_CLASS[state]}`}>{state}</span>
                  </td>
                  <td className="nowrap">{formatTimestamp(token.created_at)}</td>
                  <td className="nowrap">{formatTimestamp(token.expires_at)}</td>
                  <td className="nowrap">
                    {token.used_at
                      ? formatTimestamp(token.used_at)
                      : "\u2014"}
                    {token.used_by_endpoint_id ? (
                      <span className="cell-sub cell-mono">
                        {token.used_by_endpoint_id}
                      </span>
                    ) : null}
                  </td>
                  <td className="nowrap">
                    {token.revoked_at
                      ? formatTimestamp(token.revoked_at)
                      : "\u2014"}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="button button-small button-danger-ghost"
                      disabled={busy || state === "revoked" || state === "used"}
                      onClick={() => void handleRevoke(token)}
                    >
                      {busy ? "Revoking\u2026" : "Revoke"}
                    </button>
                  </td>
                </tr>
              );
            })}
          </DataTable>
        )}
      </Card>

      <Card
        title="Create enrollment token"
        subtitle="The token value is returned once at creation time"
      >
        <form className="form-grid" onSubmit={handleCreate} noValidate>
          <label className="field">
            <span className="field-label">Label</span>
            <input
              className="input"
              type="text"
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              placeholder="e.g. finance workstation"
              disabled={creating}
              maxLength={120}
              required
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
              value={ttl}
              onChange={(event) => setTtl(event.target.value)}
              placeholder="Server default"
              disabled={creating}
            />
          </label>

          {ttl.trim() !== "" && Number.isFinite(Number(ttl)) && Number(ttl) > 0 ? (
            <p className="field-hint form-span">
              Token lifetime: {formatDuration(Math.floor(Number(ttl)))}
            </p>
          ) : null}

          {createError ? (
            <div className="banner banner-error form-span" role="alert">
              {createError}
            </div>
          ) : null}

          <div className="button-row form-span">
            <button
              type="submit"
              className="button button-primary"
              disabled={creating}
            >
              {creating ? "Creating\u2026" : "Create enrollment token"}
            </button>
          </div>
        </form>

        {created ? (
          <div className="token-reveal" role="status" aria-live="polite">
            <div className="token-reveal-head">
              <strong>Enrollment token created</strong>
              <span className="badge badge-warn">Shown once</span>
            </div>
            <p className="token-reveal-note">
              Copy this token now. The server stores only a hash and cannot
              display it again.
            </p>
            <div className="token-value-row">
              <code className="token-value">{created.token}</code>
              <button
                type="button"
                className="button button-small"
                onClick={() => void handleCopy()}
              >
                {copied === "copied" ? "Copied" : "Copy"}
              </button>
            </div>
            <dl className="token-meta">
              <div>
                <dt>Label</dt>
                <dd>{created.label}</dd>
              </div>
              <div>
                <dt>Expires</dt>
                <dd>{formatTimestamp(created.expires_at)}</dd>
              </div>
              <div>
                <dt>Token ID</dt>
                <dd className="cell-mono">{created.id}</dd>
              </div>
            </dl>
            {copied === "failed" ? (
              <p className="token-reveal-error">
                Clipboard access was denied. Select the token above and copy it
                manually.
              </p>
            ) : null}
          </div>
        ) : null}
      </Card>
    </div>
  );
}
