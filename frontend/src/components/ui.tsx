"use client";

import Link from "next/link";
import type { ReactNode } from "react";

import { formatTimestamp } from "@/lib/format";

/* -------------------------------------------------------------------------- */
/* Layout primitives                                                          */
/* -------------------------------------------------------------------------- */

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        {description ? <p className="page-subtitle">{description}</p> : null}
      </div>
      {actions ? <div className="page-actions">{actions}</div> : null}
    </div>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card${className ? ` ${className}` : ""}`}>
      {title || actions ? (
        <header className="card-header">
          <div>
            {title ? <h2 className="card-title">{title}</h2> : null}
            {subtitle ? <p className="card-subtitle">{subtitle}</p> : null}
          </div>
          {actions ? <div className="card-actions">{actions}</div> : null}
        </header>
      ) : null}
      <div className="card-body">{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "neutral" | "positive" | "warning" | "critical" | "muted";
}) {
  return (
    <div className={`stat-card stat-${tone}`}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {hint ? <span className="stat-hint">{hint}</span> : null}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Feedback                                                                   */
/* -------------------------------------------------------------------------- */

export function StatusBadge({
  status,
}: {
  status: "online" | "offline" | "revoked" | string;
}) {
  const normalized = status.toLowerCase();
  const tone =
    normalized === "online" || normalized === "ok" || normalized === "healthy"
      ? "ok"
      : normalized === "revoked" || normalized === "failed" || normalized === "error"
        ? "bad"
        : normalized === "offline" || normalized === "warning"
          ? "warn"
          : "neutral";
  return <span className={`badge badge-${tone}`}>{status}</span>;
}

export function RoleBadge({ role }: { role: string }) {
  return <span className={`badge badge-role badge-role-${role}`}>{role}</span>;
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="banner banner-error" role="alert">
      <span>{message}</span>
      {onRetry ? (
        <button type="button" className="button button-small" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className="banner banner-notice">{children}</div>;
}

export function EmptyState({
  title,
  children,
}: {
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <p className="empty-title">{title}</p>
      {children ? <p className="empty-body">{children}</p> : null}
    </div>
  );
}

export function LoadingBlock({ label = "Loading" }: { label?: string }) {
  return (
    <div className="loading-block" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function LastUpdated({ at }: { at: Date | null }) {
  if (!at) return null;
  return (
    <span className="last-updated">
      Updated {formatTimestamp(at.toISOString())}
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Tables                                                                     */
/* -------------------------------------------------------------------------- */

export function DataTable({
  head,
  children,
  footer,
}: {
  head: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>{head}</thead>
        <tbody>{children}</tbody>
      </table>
      {footer}
    </div>
  );
}

export function BackLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Link className="back-link" href={href}>
      {children}
    </Link>
  );
}
